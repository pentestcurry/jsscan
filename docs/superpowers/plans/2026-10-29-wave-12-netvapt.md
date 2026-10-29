# Wave 12 — netvapt, scope and decoding (2026-10-29)

**Goal:** the LAN tool's target bounds and its event protocol exist in Rust, so the route
wave can drive the helper without re-deriving either.

**Spec:** `internal/netvapt/scope.go`, `probe.go`, `fingerprint.go`, with their tests.

## Landed

- Protocol v1 decoding: JSONL events folded into one record per device, merged by IP,
  ports sorted ascending, hosts sorted numerically (10.0.0.9 before 10.0.0.10). Unknown
  event types and unknown fields are skipped; a truncated final line is the tail of a
  cancelled run and is skipped, while a complete-but-invalid line is an error.
- Scope: RFC1918 only, /22../32, masked (`192.168.1.77/24` becomes `192.168.1.0/24`), with
  /31 and /32 allowed and counted truthfully by `host_count`. A coarse interface prefix
  narrows to the /24 containing the address.
- The typed decode errors: protocol version, permission, helper, bad line, IO — with
  `is_permission` so the route can turn a raw-socket refusal into a setup instruction.
- `os_hint`, `binary_path` (override, repo build, PATH), dotted-quad ordering.

## Verification

All the pure Go tests are transcribed: the merge/order fixture, the truncated tail, the
wrong-version refusal, the permission mapping, the CIDR table, the host-count edges and the
`scannablePrefixes` table including the public and loopback refusals.

## Not yet, with the reason

`Probe` (spawns the helper and kills its process group), `PrefixOnInterface`,
`InterfaceNames`/`Interfaces` (they enumerate OS interfaces, which `std` cannot do without
`unsafe` or shelling out) and `enrichHostnames` (reverse DNS). They land with the netvapt
routes, which are the only caller and the place the run lifecycle lives.
