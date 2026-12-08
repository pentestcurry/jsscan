use super::*;

impl App {
    /// `GET /api/modules` — the tool switcher's list.
    pub(super) fn module_list(&self) -> Response {
        Response::json(
            200,
            json!({
                "brand": crate::modules::DEFAULT_BRAND,
                "modules": self.modules.descriptors(),
            }),
        )
    }

    /// `GET /api/scans` — the history list, a bare array as Go writes the slice.
    pub(super) fn scans(&self, request: &Request) -> Response {
        let domain = query_text(request, "domain")
            .unwrap_or_default()
            .trim()
            .to_lowercase();

        let items = match &self.store {
            None => Vec::new(),
            Some(store) => {
                let listed = if domain.is_empty() {
                    store.list_scans()
                } else {
                    store.list_scans_by_domain(&domain)
                };
                match listed {
                    Ok(items) => items,
                    // A broken database is a 500 and says so; it is not "no scans".
                    Err(error) => return internal(error),
                }
            }
        };

        match serde_json::to_value(&items) {
            Ok(value) => Response::json(200, value),
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}` — the shell, with the operator's own credentials dropped.
    pub(super) fn scan_shell(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        match jsscan_store::read_scan::get_scan_shell_json(store, id) {
            Ok(Some(shell)) => Response::json(200, shell),
            Ok(None) => scan_not_found(),
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/urls` — host-grouped by default, row-grouped on `group=url`.
    pub(super) fn urls(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };

        let filter = query_text(request, "filter").unwrap_or_default();
        const FILTERS: [&str; 12] = [
            "",
            "all",
            "in_scope",
            "out_of_scope",
            "page",
            "js",
            "other",
            "route",
            "verified",
            "unverified",
            "config-probe",
            "ws-discovery",
        ];
        if !FILTERS.contains(&filter.as_str()) {
            return Response::json(400, json!({ "error": "invalid URI filter" }));
        }
        let filter = if filter.is_empty() {
            "in_scope".to_string()
        } else {
            filter
        };

        let sort = query_text(request, "sort").unwrap_or_default();
        if !matches!(sort.as_str(), "" | "count_asc" | "count_desc") {
            return Response::json(400, json!({ "error": "invalid URI sort" }));
        }

        let offset = query_i64(request, "offset", 0);
        let limit = query_i64(request, "limit", 100);
        let search = query_text(request, "q").unwrap_or_default();

        let url_excluded = match jsscan_store::load_url_exclusions(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        let mut host_excluded = match jsscan_store::load_exclusions(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        let hosts = match jsscan_store::load_hosts(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        // Same read-time derivation the shell applies, so the URI view and
        // the Hosts tab can never disagree about scope.
        {
            let domain = jsscan_store::scan_domain(store, id)
                .ok()
                .flatten()
                .unwrap_or_default();
            let record = store
                .get_vdp_record(&domain)
                .ok()
                .flatten()
                .and_then(|stored| serde_json::from_slice(&stored.record_json).ok());
            for host in jsscan_store::derived_exclusions(&domain, &hosts, record.as_ref()) {
                if !host_excluded.contains(&host) {
                    host_excluded.push(host);
                }
            }
        }

        let args = UrlPageArgs {
            scan_id: id,
            url_excluded: &url_excluded,
            host_excluded: &host_excluded,
            hosts: &hosts,
            offset,
            limit,
            filter: &filter,
            search: &search,
            sort: &sort,
            // Bounds the worst case (a host with thousands of URLs); the page
            // reports the totals so a cut host is visible. 0 disables it.
            max_urls_per_host: query_i64(request, "per_host", 200),
        };
        let page = if query_text(request, "group").as_deref() == Some("url") {
            jsscan_store::get_url_page(store, &args)
        } else {
            jsscan_store::get_url_page_by_host(store, &args)
        };

        match page {
            Ok(page) => match serde_json::to_value(page) {
                Ok(value) => Response::json(200, value),
                Err(error) => internal(error),
            },
            Err(error) => {
                let message = error.to_string();
                if message.contains("scan not found") {
                    Response::json(404, json!({ "error": message }))
                } else {
                    internal(error)
                }
            }
        }
    }

    /// `GET /api/scans/{id}/params` — Go's paging envelope over a lean row shape.
    ///
    /// The wire row is nine fields, not the stored row: `bound`, `occurrences` and
    /// `value_kind` are scan-time facts the tab does not render, and the skeleton is
    /// the one thing the reader needs that the row does not store.
    pub(super) fn params(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }

        let mut limit = query_i64(request, "limit", 100);
        if limit < 1 {
            limit = 100;
        }
        if limit > 500 {
            limit = 500;
        }
        let offset = query_i64(request, "offset", 0).max(0);
        let host_filter = query_text(request, "host").unwrap_or_default();
        let type_filter = query_text(request, "type").unwrap_or_default();

        let mut rows = match jsscan_store::load_params(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        if !host_filter.is_empty() {
            rows.retain(|row| row.host == host_filter);
        }
        if !type_filter.is_empty() {
            rows.retain(|row| row.param_type == type_filter);
        }

        let total = rows.len() as i64;
        let (offset, limit) = if query_text(request, "all").as_deref() == Some("1") {
            // The Parameters tab's read: the whole set, once, on tab open.
            (0, total)
        } else {
            (offset, limit)
        };
        let page: Vec<Value> = if query_text(request, "all").as_deref() == Some("1") {
            // Go's all=1 branch serialises the store rows themselves (with
            // occurrences and value_kind); the paged branch is the lean view.
            rows.into_iter()
                .map(|row| serde_json::to_value(row).unwrap_or(Value::Null))
                .collect()
        } else {
            rows.into_iter()
                .skip(offset as usize)
                .take(limit as usize)
                .map(|row| {
                    json!({
                        "scan_id": row.scan_id,
                        "host": row.host,
                        "param_name": row.param_name,
                        "source_url": row.source_url,
                        "param_type": row.param_type,
                        "http_method": row.http_method,
                        "endpoint": row.endpoint,
                        "body_shape": row.body_shape,
                        "skeleton": row.skeleton,
                    })
                })
                .collect()
        };

        Response::json(
            200,
            json!({
                "params": page,
                "total": total,
                "offset": offset,
                "limit": limit,
            }),
        )
    }

    /// `GET /api/scans/{id}/secrets` — rows verbatim, `total` the whole row count.
    ///
    /// Paged by default (`limit`/`offset`, max 500) so a cold-cache read never
    /// ships thousands of rows in one body; `?all=1` returns the whole set for
    /// the Secrets tab. The envelope always carries `total`/`offset`/`limit`.
    pub(super) fn secrets(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        let mut limit = query_i64(request, "limit", 500);
        if limit < 1 {
            limit = 500;
        }
        if limit > 500 {
            limit = 500;
        }
        let offset = query_i64(request, "offset", 0).max(0);
        match jsscan_store::load_secrets(store, id) {
            Ok(rows) => {
                let total = rows.len() as i64;
                let (offset, page): (i64, Vec<_>) =
                    if query_text(request, "all").as_deref() == Some("1") {
                        (0, rows)
                    } else {
                        (
                            offset,
                            rows.into_iter()
                                .skip(offset as usize)
                                .take(limit as usize)
                                .collect(),
                        )
                    };
                let limit = if offset == 0 && page.len() as i64 == total {
                    total
                } else {
                    limit
                };
                Response::json(
                    200,
                    json!({ "secrets": page, "total": total, "offset": offset, "limit": limit }),
                )
            }
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/hosts` — the rows the shell no longer carries.
    /// Paged like `/secrets` (`?all=1` for the full set).
    pub(super) fn hosts(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        let mut limit = query_i64(request, "limit", 500);
        if limit < 1 {
            limit = 500;
        }
        if limit > 500 {
            limit = 500;
        }
        let offset = query_i64(request, "offset", 0).max(0);
        match jsscan_store::load_hosts(store, id) {
            Ok(rows) => {
                let total = rows.len() as i64;
                let (offset, rows): (i64, Vec<_>) =
                    if query_text(request, "all").as_deref() == Some("1") {
                        (0, rows)
                    } else {
                        (
                            offset,
                            rows.into_iter()
                                .skip(offset as usize)
                                .take(limit as usize)
                                .collect(),
                        )
                    };
                let limit = if offset == 0 && rows.len() as i64 == total {
                    total
                } else {
                    limit
                };
                let rows: Vec<Value> = rows
                    .into_iter()
                    .map(|host| {
                        let mut value = serde_json::to_value(&host).unwrap_or(Value::Null);
                        if let Some(tls) = value.get_mut("tls_info") {
                            *tls = jsscan_core::tlsinfo::normalise(tls.take());
                        }
                        value
                    })
                    .collect();
                Response::json(
                    200,
                    json!({ "hosts": rows, "total": total, "offset": offset, "limit": limit }),
                )
            }
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/names` — filter and page in memory; `total` is the whole set.
    pub(super) fn names(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }

        let query = query_text(request, "q")
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let mut limit = query_i64(request, "limit", 1000);
        if limit < 1 {
            limit = 1000;
        }
        if limit > 5000 {
            limit = 5000;
        }
        let offset = query_i64(request, "offset", 0).max(0);

        let mut rows = match jsscan_store::load_names(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        let total = rows.len();
        if !query.is_empty() {
            rows.retain(|row| row.name.to_lowercase().contains(&query));
        }
        let offset = (offset as usize).min(rows.len());
        rows = rows.into_iter().skip(offset).collect();
        rows.truncate(limit as usize);
        let matched = rows.len();

        Response::json(
            200,
            json!({ "names": rows, "total": total, "matched": matched }),
        )
    }

    /// `GET /api/scans/{id}/nuclei` — the stored summary plus the result rows.
    pub(super) fn nuclei(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let shell = match jsscan_store::read_scan::get_scan_shell_json(store, id) {
            Ok(Some(shell)) => shell,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        let rows = match jsscan_store::load_nuclei(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        let summary = shell.get("nuclei").cloned().unwrap_or(Value::Null);
        // Go loads the rows into a nil slice when the table is empty, and a nil slice
        // marshals as null — the tab distinguishes that from "the stage never ran".
        let results = if rows.is_empty() {
            Value::Null
        } else {
            serde_json::to_value(&rows).unwrap_or(Value::Null)
        };
        Response::json(
            200,
            json!({
                "scan_id": id,
                "domain": shell.get("domain").cloned().unwrap_or(Value::Null),
                "nuclei": summary,
                "nuclei_results": results,
                "count": rows.len(),
            }),
        )
    }

    /// `GET /api/scans/{id}/authdiff` — a bare array, as Go writes the slice.
    pub(super) fn authdiff(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        match jsscan_store::load_authdiff(store, id) {
            Ok(rows) => {
                let values: Vec<Value> = rows
                    .into_iter()
                    .map(|row| {
                        let mut value = serde_json::to_value(&row).unwrap_or(Value::Null);
                        if let Some(object) = value.as_object_mut() {
                            // Go's row carries scan_id; the store struct does not.
                            object.insert("scan_id".to_string(), json!(id));
                        }
                        value
                    })
                    .collect();
                Response::json(200, Value::Array(values))
            }
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/tls` — hosts that have a parsed TLS record.
    pub(super) fn tls(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let shell = match jsscan_store::read_scan::get_scan_shell_json(store, id) {
            Ok(Some(shell)) => shell,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        let hosts = match jsscan_store::load_hosts(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        let rows: Vec<Value> = hosts
            .into_iter()
            .filter_map(|host| {
                host.tls_info.map(|info| {
                    json!({
                        "host": host.host,
                        "tls_info": jsscan_core::tlsinfo::normalise(info),
                    })
                })
            })
            .collect();

        // Go's nil slice marshals to null, and the tab distinguishes "no TLS records"
        // from "the read failed" by the status, not by an empty array.
        let tls_hosts = if rows.is_empty() {
            Value::Null
        } else {
            Value::Array(rows)
        };
        let count = tls_hosts.as_array().map_or(0, Vec::len);
        Response::json(
            200,
            json!({
                "scan_id": id,
                "domain": shell.get("domain").cloned().unwrap_or(Value::Null),
                "tls_hosts": tls_hosts,
                "count": count,
            }),
        )
    }

    /// `GET /api/scans/{id}/fingerprint` — the counts a caching reader validates against.
    pub(super) fn fingerprint(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        match jsscan_store::read_scan::scan_fingerprint(store, id) {
            Ok(Some(fingerprint)) => Response::json(200, fingerprint),
            Ok(None) => scan_not_found(),
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/report` — the findings as markdown.
    pub(super) fn report(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let domain = match jsscan_store::scan_domain(store, id) {
            Ok(Some(domain)) => domain,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        let (findings, rollup) = match jsscan_store::load_findings_with_rollup(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };
        let body = crate::report::render(&domain, id, &findings, &rollup);
        Response {
            status: 200,
            content_type: "text/markdown; charset=utf-8",
            headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    /// `POST /api/scans/{id}/scope` — merge a published scope file into the exclusions.
    pub(super) fn scope_import(&self, id: &str, body: &[u8]) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        crate::scope_import::import(store, id, body)
    }

    /// `DELETE /api/scans/{id}` — remove the row and every scan-scoped table with it.
    ///
    /// A running scan is a conflict, not a delete: the worker still owns rows the cascade
    /// would pull out from under it.
    pub(super) fn delete_scan(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        if self
            .queue
            .as_ref()
            .is_some_and(|queue| queue.is_running(id))
        {
            return Response::json(
                409,
                json!({ "error": "scan is running — stop it before deleting" }),
            );
        }
        match jsscan_store::delete_scan(store, id) {
            Ok(()) => Response::json(200, json!({ "id": id, "status": "deleted" })),
            Err(error) => internal(error),
        }
    }

    /// `POST /api/scans/delete` — several deletes in one request, with a per-id outcome so
    /// one running scan cannot fail the whole batch.
    pub(super) fn bulk_delete(&self, request: &Request) -> Response {
        let Some(store) = &self.store else {
            return Response::json(400, json!({ "error": "ids is required" }));
        };
        let body: Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };
        let ids: Vec<String> = body["ids"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|entry| entry.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if ids.is_empty() {
            return Response::json(400, json!({ "error": "ids is required" }));
        }

        let mut deleted: Vec<String> = Vec::new();
        let mut skipped = serde_json::Map::new();
        for id in ids {
            if self
                .queue
                .as_ref()
                .is_some_and(|queue| queue.is_running(&id))
            {
                skipped.insert(id, json!("scan is running — stop it before deleting"));
                continue;
            }
            match jsscan_store::delete_scan(store, &id) {
                Ok(()) => deleted.push(id),
                Err(error) => {
                    skipped.insert(id, json!(error.to_string()));
                }
            }
        }

        let mut response = json!({ "deleted": deleted });
        if !skipped.is_empty() {
            response["skipped"] = Value::Object(skipped);
        }
        Response::json(200, response)
    }

    /// `DELETE /api/scans/{id}/crawl` — drop the crawl output so a fresh one can start.
    ///
    /// A running crawl is a conflict: clearing rows under a live crawl would make the run
    /// write into a half-deleted set. A scan stopped mid-crawl returns to `done`, because a
    /// cleared scan with no crawl is a finished scan, not a stopped one.
    pub(super) fn clear_crawl(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if self
            .queue
            .as_ref()
            .is_some_and(|queue| queue.is_running(id))
        {
            return Response::json(409, json!({ "error": "stop the crawl before clearing" }));
        }
        if !exists(store, id) {
            return scan_not_found();
        }
        if let Err(error) = jsscan_store::clear_crawl(store, id) {
            return internal(error);
        }
        let shell = match jsscan_store::read_scan::get_scan_shell_json(store, id) {
            Ok(Some(shell)) => shell,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        let status = shell["status"].as_str().unwrap_or("").to_lowercase();
        if status == "stopped" || status == "cancelled" {
            let _ = store.clear_stopped_stage(id);
            let _ = store.set_status(id, jsscan_core::model::Status::Done, "");
            return self.shell_response(store, id);
        }
        Response::json(200, shell)
    }

    /// `POST /api/scans/{id}/cancel` and `/stop` — ask the worker to stop.
    ///
    /// A running scan's token is flipped and the pipeline ends as `stopped` with its
    /// partial data. A scan that says it is running but has no token — a restart, or a
    /// queued row — is force-stopped here, because a stop for an unknown id would be a
    /// lie about work that is not happening.
    pub(super) fn cancel_scan(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let scan = match jsscan_store::read_scan::load_scan_row(store, id) {
            Ok(Some(scan)) => scan,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        if self.queue.as_ref().is_some_and(|queue| queue.cancel(id)) {
            return Response::json(200, json!({ "status": "stopping" }));
        }

        let status = scan.status.to_lowercase();
        if matches!(
            status.as_str(),
            "queued" | "enumerating" | "probing" | "crawling"
        ) {
            let stage = if scan.stopped_stage.is_empty() {
                if status == "queued" {
                    "enumerating".to_string()
                } else {
                    status.clone()
                }
            } else {
                scan.stopped_stage.clone()
            };
            let _ = store.set_stopped_stage(id, &stage);
            let _ = store.set_status(
                id,
                jsscan_core::model::Status::Stopped,
                "stopped — partial data kept",
            );
            let _ = store.set_progress(
                id,
                &jsscan_core::model::Event {
                    stage: "stopped".into(),
                    pct: 100,
                    message: "stopped — partial data kept".into(),
                    done: true,
                    error: String::new(),
                },
            );
            return Response::json(200, json!({ "status": "stopping" }));
        }

        Response::json(
            409,
            json!({ "error": format!("scan is not running (status={})", scan.status) }),
        )
    }

    /// Queue a fresh run of an existing scan: resume, rescan and the crawl-only start all
    /// share it. The seeds are the scan's alive hosts, with the apex as the fallback so a
    /// scan whose hosts were never probed still has somewhere to begin.
    pub(super) fn submit_existing(
        &self,
        id: &str,
        status: &str,
        mode: Option<&str>,
        request: Option<&Request>,
    ) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let mut scan = match jsscan_store::read_scan::load_scan_row(store, id) {
            Ok(Some(scan)) => scan,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };

        // The URI page's toggles arrive with the crawl request. Persist them on
        // the scan before queueing, because the worker reads its flags from the
        // stored row — a toggle that only lived in this request would be lost.
        if let Some(request) = request {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
            fn apply_bool(body: &Value, key: &str, field: &mut bool) -> bool {
                match body.get(key).and_then(Value::as_bool) {
                    Some(value) if *field != value => {
                        *field = value;
                        true
                    }
                    _ => false,
                }
            }
            let mut changed = false;
            changed |= apply_bool(&body, "unlimited", &mut scan.options.unlimited);
            changed |= apply_bool(&body, "ignore_robots", &mut scan.options.ignore_robots);
            changed |= apply_bool(
                &body,
                "fetch_external_scripts",
                &mut scan.options.fetch_external_scripts,
            );
            changed |= apply_bool(&body, "auth_diff", &mut scan.options.auth_diff);
            changed |= apply_bool(&body, "verify_secrets", &mut scan.options.verify_secrets);
            changed |= apply_bool(
                &body,
                "probe_websockets",
                &mut scan.options.probe_websockets,
            );
            changed |= apply_bool(&body, "confirm_signals", &mut scan.options.confirm_signals);
            changed |= apply_bool(
                &body,
                "archived_bundles",
                &mut scan.options.archived_bundles,
            );
            if let Some(run_nuclei) = body.get("nuclei").and_then(Value::as_bool) {
                let skip = !run_nuclei;
                if scan.options.skip_nuclei != skip {
                    scan.options.skip_nuclei = skip;
                    changed = true;
                }
            }
            if changed {
                if let Err(error) = store.set_scan_options(id, &scan.options) {
                    return internal(error);
                }
            }
        }
        let Some(queue) = &self.queue else {
            return Response::json(503, json!({ "error": "no worker configured" }));
        };

        // Go's runner refuses work for a scan that is already running, and a resume
        // is only meaningful for a run that stopped: anything else is a conflict,
        // not a fresh start wearing the same id.
        if queue.is_running(id) {
            return Response::json(409, json!({ "error": "scan is already running" }));
        }
        if status == "resuming" {
            // A restart used to stamp these rows `error` while the page said
            // "use Resume". That status is a failed run, so Resume refused it.
            // Accept the old rows as well as the stopped/cancelled ones Go resumes.
            let interrupted =
                scan.status == "error" && scan.error.starts_with("interrupted by server restart");
            let resumeable = matches!(scan.status.as_str(), "stopped" | "cancelled") || interrupted;
            if !resumeable {
                return Response::json(
                    409,
                    json!({ "error": format!("nothing to resume (status={})", scan.status) }),
                );
            }
        }

        // Go's Resume dispatches on the stage the run stopped in: a crawl stop
        // seeds from the stored alive hosts and goes straight to the crawl; a
        // probe stop re-checks only the names the earlier pass never answered
        // and then continues to the crawl (Go's resumeLive).
        let resume_stage = if status == "resuming" {
            scan.stopped_stage.as_str()
        } else {
            ""
        };
        // A resume after the crawl finished (during nuclei or a later pass) must
        // not re-crawl: the frontier is empty by design and every URL is stored.
        // The pipeline consumes the marker. Any other mode clears it, so a rescan
        // is a full run and a historical marker cannot skip a crawl later.
        let post_crawl_resume = resume_stage == "nuclei" || resume_stage == "post-crawl";
        if !post_crawl_resume && !scan.stopped_stage.is_empty() {
            let _ = store.set_stopped_stage(id, "");
        }
        let resume_from_crawl = resume_stage == "crawling" || post_crawl_resume;
        let resume_from_probing = resume_stage == "probing";

        // Enumeration sources can still name hosts outside the scanned domain;
        // only names at or under it may seed the crawl.
        let domain_lc = scan.domain.to_ascii_lowercase();
        let domain_suffix = format!(".{domain_lc}");
        let in_domain = |name: &str| {
            let h = name.to_ascii_lowercase();
            h == domain_lc || h.ends_with(&domain_suffix)
        };
        // Tell the operator (and every polling page) that work is queued. The
        // single-worker queue may sit behind another scan for a long time, so a
        // resume that left the row `stopped` looked like a dead button: the page
        // kept saying stopped, the button never changed, and the run appeared to
        // do nothing when it was in fact waiting its turn. `queued` is the honest
        // state — the queue worker flips it to the stage it is actually running.
        if status == "resuming" || status == "rescanning" {
            if let Err(error) = store.set_status(id, jsscan_core::model::Status::Queued, "") {
                eprintln!("scan status not stored: {error}");
            }
            let _ = store.set_progress(
                id,
                &jsscan_core::model::Event {
                    stage: "queued".into(),
                    pct: 2,
                    message: "queued — waiting for the worker".into(),
                    done: false,
                    error: String::new(),
                },
            );
        }

        let mut seeds: Vec<String> = if resume_from_probing {
            // Pending = host rows the probe never reached. A cancelled pass
            // saves nothing, so an empty row set means every enumerated name
            // is still pending — fall back to scan_names, like Go's resumeLive.
            let pending: Vec<String> = jsscan_store::load_hosts(store, id)
                .unwrap_or_default()
                .into_iter()
                .filter(|host| {
                    matches!(host.status.as_str(), "" | "not_checked") && in_domain(&host.host)
                })
                .map(|host| format!("https://{}/", host.host))
                .collect();
            if !pending.is_empty() {
                pending
            } else {
                jsscan_store::load_names(store, id)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|name| name.name)
                    .filter(|name| in_domain(name))
                    .map(|name| format!("https://{name}/"))
                    .collect()
            }
        } else {
            jsscan_store::load_hosts(store, id)
                .unwrap_or_default()
                .into_iter()
                .filter(|host| {
                    host.status == "alive" && !host.out_of_scope && in_domain(&host.host)
                })
                .map(|host| format!("https://{}/", host.host))
                .collect()
        };
        if seeds.is_empty() {
            seeds.push(format!("https://{}/", scan.domain));
        }
        let job = Job {
            scan_id: id.to_string(),
            options: ScanOptions {
                domain: scan.domain.clone(),
                max_requests: std::env::var("JSSCAN_MAX_REQUESTS")
                    .ok()
                    .and_then(|value| value.parse().ok())
                    // Go's runner hardwires Unlimited for the URI crawl — the only
                    // budgets are the stall gate and the body budget. The env var is
                    // an explicit operator ceiling, not a default: an unset value
                    // must not silently cap a long scan at 500 requests.
                    .unwrap_or(u64::MAX),
                // The UI no longer offers a picker: it sends every available
                // source/tool, so a non-empty list means "enumerate". A crawl-only
                // start goes straight to the crawl; re-running the enumerators
                // there would make the URI page's Crawl button wait on eight tools.
                // A resume that stopped during the crawl continues from the
                // stored alive hosts: no re-enumeration, no re-probe — the same
                // split Go's runner makes between resumeLive and runCrawl.
                enumerate: !resume_from_crawl
                    && !resume_from_probing
                    && status != "crawling"
                    && (!scan.options.sources.is_empty()
                        || !scan.options.tools.is_empty()
                        || std::env::var("JSSCAN_ENUM").is_ok()),
                // A resumed enum-only scan stays enum-only; a crawl resume
                // already probed, so the flag is inert there.
                live: scan.options.live,
                auth_headers: Vec::new(),
                second_headers: Vec::new(),
                // A resume of an opted-in scan keeps asking the archive.
                archived_bundles: scan.options.archived_bundles,
                workers: 0,
                // When the user chose unlimited crawling, honour that by keeping
                // stall_pages at 0 (disabled).  A non-unlimited scan that never stored
                // a stall_pages value gets the pipeline default so a plain single-host
                // crawl still terminates without manual intervention.
                stall_pages: if scan.options.stall_pages != 0 {
                    scan.options.stall_pages
                } else if scan.options.unlimited {
                    0
                } else {
                    jsscan_core::model::DEFAULT_STALL_PAGES
                },
                skip_live: resume_from_crawl || status == "crawling",
                collect_evidence: scan.options.collect_evidence,
                probe_resume: resume_from_probing,
                unlimited: scan.options.unlimited,
            },
            seeds,
        };
        if !queue.submit(job) {
            return Response::json(503, json!({ "error": "worker gone" }));
        }

        let mut body = json!({ "id": id, "status": status });
        if let Some(mode) = mode {
            body["mode"] = json!(mode);
        }
        Response::json(202, body)
    }

    /// `POST /api/scans/{id}/exclude` and `/exclude-urls`: replace the scan's scope list.
    ///
    /// The body carries structured entries and/or pasted text; both go through the same
    /// paste parser, so a host list pasted as a numbered document lands identically to one
    /// sent as JSON. The list is replaced, not merged — the endpoint's name says "set",
    /// and the scope-import route exists for merging.
    pub(super) fn exclude(&self, request: &Request, id: &str, urls: bool) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let body: Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };
        let text = body["text"].as_str().unwrap_or("");
        let list_key = if urls { "patterns" } else { "hosts" };
        let mut values: Vec<String> = body[list_key]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|entry| entry.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();

        let parsed = if urls {
            if !text.is_empty() {
                values.extend(jsscan_store::parse_url_exclude_text(text));
            }
            jsscan_store::parse_url_exclude_text(&values.join("\n"))
        } else {
            if !text.is_empty() {
                values.extend(jsscan_store::parse_exclude_text(text));
            }
            jsscan_store::parse_exclude_text(&values.join("\n"))
        };

        if !exists(store, id) {
            return scan_not_found();
        }
        let written = if urls {
            store.set_url_exclusions(id, &parsed)
        } else {
            store.set_exclusions(id, &parsed)
        };
        if let Err(error) = written {
            return internal(error);
        }
        self.shell_response(store, id)
    }

    /// `DELETE` on either exclusion list: clear it, then answer with the shell.
    pub(super) fn clear_scope_list(&self, id: &str, urls: bool) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let cleared = if urls {
            store.set_url_exclusions(id, &[])
        } else {
            store.set_exclusions(id, &[])
        };
        if let Err(error) = cleared {
            return internal(error);
        }
        self.shell_response(store, id)
    }

    /// `PATCH /api/scans/{id}/schedule` — edit monitoring settings in place.
    ///
    /// Clearing the interval clears the monitor outright; a paused flag on a scan that no
    /// longer recurs would only confuse the history badge.
    pub(super) fn patch_schedule(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let body: Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };

        let interval_override = match optional_i64(&body, "schedule_interval_min") {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };
        let paused_override = match optional_bool(&body, "schedule_paused") {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };
        let webhook_override = match optional_string(&body, "webhook_url") {
            Ok(value) => value,
            Err(_) => return Response::json(400, json!({ "error": "invalid JSON body" })),
        };

        let shell = match jsscan_store::read_scan::get_scan_shell_json(store, id) {
            Ok(Some(shell)) => shell,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        let options = shell.get("options").cloned().unwrap_or(Value::Null);
        let mut interval = options["schedule_interval_min"].as_i64().unwrap_or(0);
        let mut paused = options["schedule_paused"].as_bool().unwrap_or(false);
        let mut webhook = options["webhook_url"].as_str().unwrap_or("").to_string();

        if let Some(value) = interval_override {
            if value < 0 {
                return Response::json(
                    400,
                    json!({ "error": "schedule_interval_min cannot be negative" }),
                );
            }
            interval = value;
        }
        if let Some(value) = paused_override {
            paused = value;
        }
        if let Some(value) = webhook_override {
            webhook = value;
        }
        if interval <= 0 {
            paused = false;
        }

        if let Err(error) = store.set_scan_schedule(id, interval as u32, paused, &webhook) {
            return internal(error);
        }
        self.shell_response(store, id)
    }

    /// Answer with the scan shell, the shape every mutation that touches scope returns.
    pub(super) fn shell_response(&self, store: &Store, id: &str) -> Response {
        match jsscan_store::read_scan::get_scan_shell_json(store, id) {
            Ok(Some(shell)) => Response::json(200, shell),
            Ok(None) => scan_not_found(),
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/findings` — collapsed rows plus the estate rollup.
    pub(super) fn findings(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        let domain = match jsscan_store::scan_domain(store, id) {
            Ok(Some(domain)) => domain,
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        };
        match jsscan_store::load_findings_with_rollup(store, id) {
            Ok((findings, rollup)) => Response::json(
                200,
                json!({
                    "scan_id": id,
                    "domain": domain,
                    "findings": findings,
                    "rollup": rollup,
                    "count": findings.len(),
                }),
            ),
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/evidence` — one filtered page plus the roll-up.
    pub(super) fn evidence(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        match jsscan_store::scan_domain(store, id) {
            Ok(Some(_)) => {}
            Ok(None) => return scan_not_found(),
            Err(error) => return internal(error),
        }

        let filter = jsscan_store::EvidenceFilter {
            source: query_text(request, "source")
                .unwrap_or_default()
                .trim()
                .to_lowercase(),
            host: query_text(request, "host")
                .unwrap_or_default()
                .trim()
                .to_lowercase(),
            kind: query_text(request, "kind")
                .unwrap_or_default()
                .trim()
                .to_lowercase(),
            query: query_text(request, "q").unwrap_or_default(),
            // The handler echoes the requested bounds; the store clamps what it uses.
            limit: query_i64(request, "limit", 200),
            offset: query_i64(request, "offset", 0),
            include_detail: matches!(query_text(request, "detail").as_deref(), Some("1"))
                || matches!(query_text(request, "raw").as_deref(), Some("1")),
            only_unverified: false,
        };

        let (rows, total) = match jsscan_store::get_evidence(store, id, &filter) {
            Ok(page) => page,
            Err(error) => return internal(error),
        };
        let summary = match jsscan_store::get_evidence_summary(store, id) {
            Ok(summary) => summary,
            Err(error) => return internal(error),
        };
        let auth_configured = jsscan_store::auth_configured(store, id).unwrap_or(false);

        Response::json(
            200,
            json!({
                "scan_id": id,
                "summary": summary,
                "rows": rows,
                "total": total,
                "offset": filter.offset,
                "limit": filter.limit,
                "auth_configured": auth_configured,
            }),
        )
    }

    /// `GET /api/scans/{id}/module-exports` — structure facts, bounded at the read.
    pub(super) fn module_exports(&self, request: &Request, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        let mut limit = query_i64(request, "limit", 1000);
        if limit < 1 {
            limit = 1000;
        }
        if limit > 5000 {
            limit = 5000;
        }
        match jsscan_store::load_module_exports(store, id) {
            Ok(mut rows) => {
                let total = rows.len();
                rows.truncate(limit as usize);
                Response::json(200, json!({ "rows": rows, "total": total }))
            }
            Err(error) => internal(error),
        }
    }

    /// `GET /api/scans/{id}/source-names` — identifiers grouped by the map they came from.
    pub(super) fn source_names(&self, id: &str) -> Response {
        let Some(store) = &self.store else {
            return scan_not_found();
        };
        if !exists(store, id) {
            return scan_not_found();
        }
        let rows = match jsscan_store::load_source_names(store, id) {
            Ok(rows) => rows,
            Err(error) => return internal(error),
        };

        let total = rows.len();
        let mut order: Vec<String> = Vec::new();
        let mut groups: HashMap<String, (String, Vec<String>)> = HashMap::new();
        for row in &rows {
            let source_url = row["source_url"].as_str().unwrap_or_default().to_string();
            let host = row["host"].as_str().unwrap_or_default().to_string();
            let name = row["name"].as_str().unwrap_or_default().to_string();
            let entry = groups.entry(source_url.clone()).or_insert_with(|| {
                order.push(source_url.clone());
                (host, Vec::new())
            });
            entry.1.push(name);
        }

        let maps: Vec<Value> = order
            .into_iter()
            .filter_map(|source_url| {
                groups.remove(&source_url).map(|(host, names)| {
                    json!({
                        "host": host,
                        "source_url": source_url,
                        "count": names.len(),
                        "names": names,
                    })
                })
            })
            .collect();

        Response::json(200, json!({ "maps": maps, "total": total }))
    }

    /// `POST /api/scans` — create the row and answer. The scan itself is not started
    /// here: there is no supervisor to run it, and a thread that dies silently is a
    /// scan that looks queued forever.
    pub(super) fn create_scan(&self, request: &Request) -> Response {
        let Some(store) = &self.store else {
            return Response::json(503, json!({ "error": "no store configured" }));
        };

        let body: Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(error) => {
                return Response::json(400, json!({ "error": format!("bad json: {error}") }))
            }
        };
        let domain = body["domain"]
            .as_str()
            .unwrap_or_default()
            .trim()
            .to_string();
        if domain.is_empty() {
            return Response::json(400, json!({ "error": "domain is required" }));
        }
        // The domain names files in exports (`{domain}.json`) and flows into
        // response headers: CR/LF or a quote would split the header or inject a
        // filename. Go lowercases at this door; this port also refuses everything
        // outside the characters a hostname can carry.
        if !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            return Response::json(
                400,
                json!({ "error": "domain contains invalid characters" }),
            );
        }

        let id = format!("scan-{}", next_id());
        // Store every option the request carried: unlimited, the nuclei opt-out,
        // source/tool lists, crawl flags and tuning all live in this object.
        let mut options: jsscan_core::model::Options = match serde_json::from_slice(&request.body) {
            Ok(options) => options,
            Err(error) => return Response::json(400, json!({ "error": error.to_string() })),
        };
        options.domain = domain.clone();
        // Go pins the jsdetect pack at create time; the export JSON carries it.
        options.knowledge_version = crate::knowledge::load().knowledge_version.clone();
        // A subdomain target is a single host, not an estate. Enumerating
        // `<label>.<apex>` spends the eight tools to rediscover the host the operator
        // already named, and reaches into a parent zone they did not ask about. The
        // UI promises this ("Subdomain detected — discovery will be skipped") and the
        // Go runner did it; the Rust port only printed the hint, so a dashboard start
        // of `uat-app.example.in` still enumerated. Clear the lists so the pipeline's
        // own `enumerate` flag (derived from them) goes false and the seed is probed
        // and crawled directly.
        if looks_like_subdomain(&domain) {
            options.sources.clear();
            options.tools.clear();
        } else if options.sources.is_empty() && options.tools.is_empty() {
            // An API scan that omits sources/tools used to silently skip enumeration
            // while every dashboard start sent the full set. Default an empty list to
            // the recommended set so API and GUI starts behave the same.
            options.sources = jsscan_enum::tools::RECOMMENDED_PASSIVE_SOURCES
                .iter()
                .map(|name| name.to_string())
                .collect();
            options.tools = jsscan_enum::tools::RECOMMENDED_TOOLS
                .iter()
                .map(|name| name.to_string())
                .collect();
        }

        match store.create_scan(&id, &options) {
            Ok(_) => {
                // The row exists before the job is queued, so a worker that finishes
                // instantly cannot race the insert.
                let queued = self.queue.as_ref().map(|queue| {
                    queue.submit(Job {
                        scan_id: id.clone(),
                        options: ScanOptions {
                            domain: domain.clone(),
                            // The request carries no cap yet; the environment lets a
                            // live run choose one so it can terminate.
                            enumerate: !options.sources.is_empty()
                                || !options.tools.is_empty()
                                || std::env::var("JSSCAN_ENUM").is_ok(),
                            // The wire flag, honoured: false is an enum-only scan.
                            live: options.live,
                            auth_headers: Vec::new(),
                            second_headers: Vec::new(),
                            archived_bundles: options.archived_bundles,
                            workers: 0,
                            stall_pages: if options.stall_pages != 0 {
                                options.stall_pages
                            } else if options.unlimited {
                                0
                            } else {
                                jsscan_core::model::DEFAULT_STALL_PAGES
                            },
                            skip_live: false,
                            collect_evidence: options.collect_evidence,
                            probe_resume: false,
                            unlimited: options.unlimited,
                            max_requests: std::env::var("JSSCAN_MAX_REQUESTS")
                                .ok()
                                .and_then(|value| value.parse().ok())
                                // Go's runner hardwires Unlimited for the URI crawl — the only
                                // budgets are the stall gate and the body budget. The env var is
                                // an explicit operator ceiling, not a default: an unset value
                                // must not silently cap a long scan at 500 requests.
                                .unwrap_or(u64::MAX),
                        },
                        seeds: vec![format!("https://{domain}/")],
                    })
                });

                match queued {
                    Some(true) => Response::json(202, json!({ "id": id, "status": "queued" })),
                    Some(false) => Response::json(503, json!({ "error": "worker gone", "id": id })),
                    None => Response::json(
                        202,
                        json!({ "id": id, "status": "queued", "warnings": ["no worker configured"] }),
                    ),
                }
            }
            Err(error) => internal(error),
        }
    }
}

/// Multi-label public suffixes where three labels are still a registrable apex
/// (`foo.co.in` is an apex, not a subdomain of `co.in`). Mirrors the dashboard's
/// `MULTI_LABEL_SUFFIXES` so the API and the UI agree on what "subdomain" means.
const MULTI_LABEL_SUFFIXES: &[&str] = &[
    "co.uk", "gov.uk", "ac.uk", "org.uk", "me.uk", "co.in", "co.jp", "com.au", "net.au",
    "org.au", "co.nz", "co.za", "com.br", "com.mx", "com.ar", "com.tr", "co.kr", "or.kr",
    "co.id", "com.sg", "com.hk", "co.th", "com.ph", "com.my",
];

/// Whether a target names a specific host under an apex instead of the apex itself.
/// A subdomain target is seeded, probed and crawled directly — no enumeration.
fn looks_like_subdomain(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() <= 2 {
        return false;
    }
    let suffix = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if MULTI_LABEL_SUFFIXES.contains(&suffix.as_str()) {
        return labels.len() > 3;
    }
    true
}
