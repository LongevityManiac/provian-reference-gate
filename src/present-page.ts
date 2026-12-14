/**
 * THE REQUESTER'S PAGE — the challenge as a QR code, updated with the decision on its own.
 *
 * The QR code is the provian.ai challenge link: a phone camera opens it straight in Provian. The
 * challenge names this gate's decide endpoint as its return address, so after the burn the
 * presenter's app sends the token there itself, and this page reads the decision from
 * `GET /gates/<policy>/status?challenge=<nonce>`. Nobody copies or pastes anything.
 */
import type { GatePolicy } from './types.js';

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] as string));
}

export function presentPage(p: { gate: string; policy: GatePolicy; link: string; qrSvg: string; nonce: string; expiresAt: number | null }): string {
  const statusUrl = `/gates/${encodeURIComponent(p.policy.slug)}/status?challenge=${encodeURIComponent(p.nonce)}`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(p.policy.name)} · ${escapeHtml(p.gate)}</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b0e14;color:#e8ebf0;margin:0;display:flex;justify-content:center}
main{max-width:420px;padding:32px 20px;text-align:center}
h1{font-size:22px;margin:0 0 6px} p{color:#aab2bf;line-height:1.5}
.qr{background:#fff;border-radius:16px;padding:12px;margin:20px auto;width:260px}
.qr svg{width:100%;height:auto;display:block}
a{color:#7fb2ff;word-break:break-all;font-size:12px}
#state{font-size:18px;font-weight:600;margin-top:20px}
.allow{color:#5fd39b}.block{color:#ff7a7a}
ul{text-align:left;color:#aab2bf;font-size:14px}
</style></head><body><main>
<h1>${escapeHtml(p.policy.name)}</h1>
<p>${escapeHtml(p.gate)} asks for a Provian presentation. Scan this code with your phone's camera to open it in Provian.</p>
<div class="qr" role="img" aria-label="Challenge QR code">${p.qrSvg}</div>
<p><a href="${escapeHtml(p.link)}">Open in Provian on this device</a></p>
<div id="state" role="status" aria-live="polite">Waiting for your presentation</div>
<ul id="reasons"></ul>
</main>
<script>
(function(){
  var url=${JSON.stringify(statusUrl)}, expiresAt=${p.expiresAt === null ? 'null' : String(p.expiresAt)};
  var state=document.getElementById('state'), list=document.getElementById('reasons');
  function done(d){
    state.textContent = d.decision === 'allow' ? 'Admitted' : 'Not admitted';
    state.className = d.decision;
    (d.reasons||[]).slice(0,6).forEach(function(r){var li=document.createElement('li');li.textContent=r;list.appendChild(li);});
  }
  function poll(){
    if (expiresAt !== null && Date.now()/1000 > expiresAt + 60){ state.textContent='This code expired. Reload the page for a new one.'; return; }
    fetch(url,{cache:'no-store'}).then(function(r){return r.json();}).then(function(s){
      if (s && s.state === 'decided') { done(s); return; }
      setTimeout(poll, 2000);
    }).catch(function(){ setTimeout(poll, 4000); });
  }
  setTimeout(poll, 2000);
})();
</script>
</body></html>`;
}
