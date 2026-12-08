<script lang="ts">
  import { arr } from '../lib/format';
  import type { HostRow, TlsCertificate } from '../lib/scan-types';

  let { hosts, loading }: { hosts: HostRow[] | null; loading: boolean } = $props();

  const rows = $derived(hosts ?? []);
  const tlsHosts = $derived(rows.filter((host) => host.tls_info));

  function certState(cert: TlsCertificate): string {
    if (cert.is_expired) return 'EXPIRED';
    if (cert.is_expiring_soon) return 'Expiring Soon';
    return 'Valid';
  }

  function certStateClass(cert: TlsCertificate): string {
    if (cert.is_expired) return 'err';
    if (cert.is_expiring_soon) return 'warn';
    return 'ok';
  }
</script>

{#if loading && !hosts}
  <div class="muted">Loading host rows…</div>
{:else}
  <div class="muted" style="margin-bottom: 1rem;">
    {tlsHosts.length} host(s) with TLS info out of {rows.length} total hosts
  </div>

  {#if tlsHosts.length}
    {#each tlsHosts as host (host.host)}
      {@const tls = host.tls_info!}
      {@const certs = tls.certificates ?? []}
      <details class="tls-host">
        <summary>
          <strong>{host.host}</strong> — {tls.version} · {tls.cipher_suite} ·
          {#if tls.valid}<span class="ok">Valid</span>{:else}<span class="err">Invalid</span>{/if}
        </summary>
        <div class="muted">JA4S (wire): {tls.ja4s || 'N/A'} | Client config hash (not JA3): {tls.client_config_sha256 || tls.ja3 || 'N/A'}</div>
        <div class="muted">ServerHello hash: {tls.server_hello_sha256 || tls.ja3s || 'N/A'} | Handshake: {(tls.handshake_ms ?? tls.handshake_time ?? '—')}ms</div>
        <div class="muted">ALPN: {arr(tls.alpn).join(', ') || 'N/A'} | OCSP Stapling: {tls.ocsp_stapling ? 'Yes' : 'No'} | TLS Ticket: {tls.tls_ticket ? 'Yes' : 'No'} | ECH: {host.ech_adserved ? 'advertised' : 'not advertised'}</div>
        {#if tls.error}<div class="err">{tls.error}</div>{/if}
        {#if certs.length}
          <details>
            <summary>Certificates ({certs.length})</summary>
            {#each certs as cert, index (`${cert.subject ?? ''}-${index}`)}
              <details>
                <summary>{cert.subject} — <span class={certStateClass(cert)}>{certState(cert)}</span></summary>
                <div class="muted">Issuer: {cert.issuer}</div>
                <div class="muted">Serial: {cert.serial_number}</div>
                <div class="muted">Not Before: {cert.not_before} | Not After: {cert.not_after} ({cert.days_until_expiry} days)</div>
                <div class="muted">SANs: {arr(cert.dns_names).join(', ')}</div>
                <div class="muted">Key: {cert.public_key_algorithm} {cert.public_key_size} bits | Sig: {cert.signature_algorithm}</div>
                <div class="muted">SHA256: {cert.sha256_fingerprint}</div>
                <div class="muted">Key Usage: {arr(cert.key_usage).join(', ')}</div>
                <div class="muted">Ext Key Usage: {arr(cert.ext_key_usage).join(', ')}</div>
              </details>
            {/each}
          </details>
        {/if}
      </details>
    {/each}
  {:else}
    <p class="muted">No TLS data available. Run a scan with live check enabled.</p>
  {/if}
{/if}
