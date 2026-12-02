TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>ApexRecon report: {{ d.meta.target }}</title>
<style>
:root{--ink:#1b1f24;--mute:#5b6570;--line:#d9dee3;--bg:#fff;--soft:#f5f7f9;--crit:#b00020;--high:#d1531a;--med:#b7791f;--low:#2b6cb0;--info:#5b6570}
@media (prefers-color-scheme:dark){:root{--ink:#e7eaee;--mute:#9aa5b1;--line:#2f3741;--bg:#14181d;--soft:#1b2027}}
body{font:14px/1.5 -apple-system,Segoe UI,Roboto,Arial,sans-serif;color:var(--ink);background:var(--bg);margin:0}
main{max-width:1040px;margin:0 auto;padding:32px 24px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 8px;border-bottom:2px solid var(--line);padding-bottom:4px}
.sub{color:var(--mute)}.cards{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}
.card{background:var(--soft);border:1px solid var(--line);border-radius:8px;padding:10px 14px;min-width:110px}
.card b{display:block;font-size:22px}
table{width:100%;border-collapse:collapse;margin:8px 0;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-word}
th{background:var(--soft)}
.r{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff}
.critical{background:var(--crit)}.high{background:var(--high)}.medium{background:var(--med)}.low{background:var(--low)}.info{background:var(--info)}
.added{color:var(--crit);font-weight:600}.removed{color:var(--mute);text-decoration:line-through}
.note{background:var(--soft);border-left:4px solid var(--med);padding:8px 12px;margin:8px 0;color:var(--mute)}
.wrap{overflow-x:auto}code{font-size:12px}
</style></head><body><main>
<h1>ApexRecon attack surface report</h1>
<div class="sub">{{ d.meta.target }} &middot; scan #{{ d.meta.scan_id }} &middot; {{ d.meta.started_at }} &middot; modules: {{ d.meta.modules }}</div>
<div class="note">Generated from public data sources. Findings are leads for validation, not confirmed vulnerabilities. Authorized use only.</div>

<div class="cards">
{% for label, n in d.counts.items() %}<div class="card"><b>{{ n }}</b>{{ label }}</div>{% endfor %}
</div>

{% if d.ai_summary_html %}<h2>Executive summary (AI-assisted)</h2><div>{{ d.ai_summary_html }}</div>{% endif %}

{% if d.domain_info %}<h2>Domain registration</h2><table>
{% for k, v in d.domain_info.items() %}<tr><th style="width:160px">{{ k|replace('_', ' ') }}</th><td>{{ v }}</td></tr>{% endfor %}</table>{% endif %}

<h2>Top findings</h2>
{% if d.top %}<div class="wrap"><table><tr><th>Risk</th><th>Category</th><th>Asset</th><th>Detail</th></tr>
{% for t in d.top %}<tr><td><span class="r {{ t.risk }}">{{ t.risk }}</span></td><td>{{ t.category }}</td><td>{{ t.asset }}</td><td>{{ t.detail }}</td></tr>{% endfor %}
</table></div>{% else %}<p class="sub">No notable findings.</p>{% endif %}

{% if d.delta %}<h2>Changes since scan #{{ d.delta.old_scan }}</h2>
{% if d.delta.modules_differ %}<div class="note">The two scans used different modules, so some differences may reflect coverage, not change.</div>{% endif %}
{% for w in d.delta.warnings %}<div class="note">{{ w }}</div>{% endfor %}
<p><span class="added">{{ d.delta_added }} confirmed new</span> &middot; {{ d.delta_removed }} confirmed gone{% if d.delta_unverified %} &middot; {{ d.delta_unverified }} unverified (a data source failed in one of the scans){% endif %}</p>
{% for kind, k in d.delta.kinds.items() if k.added or k.removed %}<h3>{{ kind }}</h3>
<ul>{% for a in k.added[:50] %}<li class="added">+ {{ a }}</li>{% endfor %}{% if k.added|length > 50 %}<li>... {{ k.added|length - 50 }} more (see JSON export)</li>{% endif %}
{% for a in k.removed[:50] %}<li class="removed">- {{ a }}</li>{% endfor %}{% if k.removed|length > 50 %}<li>... {{ k.removed|length - 50 }} more (see JSON export)</li>{% endif %}</ul>{% endfor %}
{% for kind, k in d.delta.kinds.items() if k.unverified_added or k.unverified_removed %}<h3>{{ kind }} (unverified)</h3>
<ul>{% for a in k.unverified_added[:20] %}<li>? {{ a }} (may not be new)</li>{% endfor %}{% for a in k.unverified_removed[:20] %}<li>? {{ a }} (may still exist)</li>{% endfor %}</ul>{% endfor %}
{% if d.delta.changed %}<h3>Changed attributes</h3><table><tr><th>Asset</th><th>Field</th><th>Before</th><th>After</th></tr>
{% for c in d.delta.changed %}<tr><td>{{ c.asset }}</td><td>{{ c.field }}</td><td>{{ c.old }}</td><td>{{ c.new }}</td></tr>{% endfor %}</table>{% endif %}{% endif %}

<h2>Source health</h2>
<table><tr><th>Source</th><th>Status</th></tr>{% for k, v in d.source_status.items() %}<tr><td>{{ k }}</td><td>{{ v }}</td></tr>{% endfor %}</table>
{% if d.failed_sources %}<div class="note"><b>Incomplete data:</b> {{ d.failed_sources|join(', ') }} failed during this scan, so the results below may be missing assets. Re-run the scan before treating absences or changes as real.</div>{% endif %}

<h2>Hosts ({{ d.live_subdomains|length }}{% if d.wildcard_count %}, {{ d.wildcard_count }} wildcard false positives excluded{% endif %})</h2>
<div class="wrap"><table><tr><th>Host</th><th>IPs</th><th>DNS</th><th>HTTP</th><th>Sources</th><th>Hints</th></tr>
{% for s in d.live_subdomains %}<tr><td>{{ s.name }}</td><td>{{ s.ip_label }}</td><td>{{ s.dns_status or '-' }}</td>
<td>{{ s.http_status or '-' }} {{ s.server or '' }}</td><td>{{ s.sources|join(', ') }}</td><td>{% for t in s.tags %}<span class="r {{ s.risk }}">{{ t }}</span> {% endfor %}</td></tr>{% endfor %}</table></div>

{% if d.dns %}<h2>DNS and email security</h2><div class="wrap"><table><tr><th>Risk</th><th>Type</th><th>Value</th><th>Finding</th></tr>
{% for r in d.dns %}<tr><td><span class="r {{ r.risk }}">{{ r.risk }}</span></td><td>{{ r.rtype }}</td><td>{{ r.value }}</td><td>{{ r.note }}</td></tr>{% endfor %}</table></div>{% endif %}

{% if d.ips %}<h2>IP context</h2><div class="wrap"><table><tr><th>IP</th><th>Network / ASN</th><th>Country</th><th>Exposure</th></tr>
{% for i in d.ips %}<tr><td>{{ i.ip }}{% if i.historical %}<br><span class="r low">historical</span>{% endif %}</td><td>{{ i.network or '-' }}{% if i.asn %}<br>AS{{ i.asn }} {{ i.as_name or '' }}{% endif %}</td><td>{{ i.country or '-' }}</td>
<td>{% if i.cdn %}CDN edge ({{ i.cdn }}): origin hidden, ports describe the CDN{% else %}{{ i.ports or '-' }}{% if i.services %}<br>{{ i.services|join(', ') }}{% endif %}{% endif %}{% if i.note %}<br><em>{{ i.note }}</em>{% endif %}</td></tr>{% endfor %}</table></div>{% endif %}

{% if d.routes %}<h2>Notable routes ({{ d.routes|length }})</h2><div class="wrap"><table><tr><th>Risk</th><th>Category</th><th>URL</th></tr>
{% for r in d.routes[:100] %}<tr><td><span class="r {{ r.risk }}">{{ r.risk }}</span></td><td>{{ r.category }}</td><td>{{ r.url }}</td></tr>{% endfor %}</table></div>{% endif %}

{% if d.buckets %}<h2>Cloud storage</h2><div class="wrap"><table><tr><th>Provider</th><th>Bucket</th><th>Access</th><th>Risk</th></tr>
{% for b in d.buckets if b.access_status != 'unchecked' %}<tr><td>{{ b.provider }}</td><td>{{ b.url }}</td><td>{{ b.access_status }}</td><td><span class="r {{ b.risk }}">{{ b.risk }}</span></td></tr>{% endfor %}</table></div>
{% if d.buckets_unchecked %}<p class="sub">{{ d.buckets_unchecked }} candidate names were generated but not checked (run with --check-buckets).</p>{% endif %}{% endif %}

{% if d.documents %}<h2>Documents ({{ d.documents|length }})</h2><div class="wrap"><table><tr><th>URL</th><th>Author</th><th>Last modified by</th><th>Software</th><th>Paths</th></tr>
{% for x in d.documents[:100] %}<tr><td>{{ x.url }}</td><td>{{ x.metadata.author or '' }}</td><td>{{ x.metadata.last_modified_by or '' }}</td><td>{{ x.metadata.software or '' }} {{ x.metadata.software_version or x.metadata.producer or '' }}</td><td>{{ x.metadata.paths or '' }} {{ x.metadata.unc_paths or '' }}{% if x.metadata.path_users %}<br>accounts: {{ x.metadata.path_users }}{% endif %}</td></tr>{% endfor %}</table></div>{% endif %}

{% if d.identity %}<h2>Identity and leak indicators</h2><div class="wrap"><table><tr><th>Risk</th><th>Type</th><th>Value</th><th>Detail</th></tr>
{% for i in d.identity %}<tr><td><span class="r {{ i.risk }}">{{ i.risk }}</span></td><td>{{ i.kind }}</td><td>{{ i.value }}</td><td>{{ i.detail }}</td></tr>{% endfor %}</table></div>{% endif %}

{% if d.dork_hits %}<h2>Search-engine exposure</h2><div class="wrap"><table><tr><th>Risk</th><th>Category</th><th>URL</th></tr>
{% for h in d.dork_hits %}<tr><td><span class="r {{ h.risk }}">{{ h.risk }}</span></td><td>{{ h.category }}</td><td>{{ h.url }}</td></tr>{% endfor %}</table></div>{% endif %}
</main></body></html>"""
