#!/usr/bin/env python3
import json
import sys
import datetime
from html import escape
from collections import Counter

def get(d, path, default=None):
    cur = d
    for p in path:
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return default
    return cur

def main():
    if len(sys.argv) < 3:
        print("Uso: scripts/sbom_report.py sbom.cdx.json reports/sbom.html", file=sys.stderr)
        sys.exit(2)

    in_path = sys.argv[1]
    out_path = sys.argv[2]

    with open(in_path, "r", encoding="utf-8") as f:
        sbom = json.load(f)

    components = sbom.get("components", []) or []
    meta_ts = get(sbom, ["metadata", "timestamp"])
    tool = (get(sbom, ["metadata", "tools", 0, "name"])
            or get(sbom, ["metadata", "tools", 0, "vendor"])
            or "Trivy/CycloneDX")
    subject = get(sbom, ["metadata", "component", "name"]) or "(sem componente principal)"
    spec = sbom.get("specVersion", "-")
    serial = sbom.get("serialNumber", "-")
    bom_format = sbom.get("bomFormat", "CycloneDX")

    norm = []
    for c in components:
        licenses = ", ".join([
            (lic.get("license", {}) or {}).get("name", "") or (lic.get("license", {}) or {}).get("id", "")
            for lic in (c.get("licenses") or [])
        ]).strip(", ")

        norm.append({
            "type": c.get("type", "-"),
            "name": c.get("name", "-"),
            "version": c.get("version", "-"),
            "purl": c.get("purl", ""),
            "cpe": (c.get("cpe") or ""),
            "licenses": licenses or "",
        })

    type_counts = Counter([x["type"] for x in norm])
    now = datetime.datetime.now().isoformat(timespec="seconds")

    def row(x):
        return (
            "<tr>"
            f"<td>{escape(x['type'])}</td>"
            f"<td><strong>{escape(x['name'])}</strong></td>"
            f"<td>{escape(x['version'])}</td>"
            f"<td class='mono'>{escape(x['purl'])}</td>"
            f"<td class='mono'>{escape(x['cpe'])}</td>"
            f"<td class='muted'>{escape(x['licenses'])}</td>"
            "</tr>"
        )

    type_cards = "".join(
        f"<div class='pill'><span class='k'>{escape(t)}</span><span class='v'>{n}</span></div>"
        for t, n in sorted(type_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    )

    rows_html = "\n".join(row(x) for x in sorted(norm, key=lambda x: (x["type"], x["name"], x["version"])))

    html = f"""<!doctype html>
<html lang="pt-br">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>SBOM (CycloneDX) — {escape(subject)}</title>
  <style>
    :root {{
      --bg:#0b1020; --panel:rgba(255,255,255,.06); --panel2:rgba(255,255,255,.10);
      --border:rgba(255,255,255,.12); --text:rgba(255,255,255,.92); --muted:rgba(255,255,255,.70);
      --shadow:0 14px 40px rgba(0,0,0,.35); --radius:14px; --blue:#60a5fa;
    }}
    @media (prefers-color-scheme: light) {{
      :root {{ --bg:#f6f7fb; --panel:rgba(0,0,0,.05); --panel2:rgba(0,0,0,.08); --border:rgba(0,0,0,.12);
              --text:rgba(0,0,0,.88); --muted:rgba(0,0,0,.60); --shadow:0 14px 40px rgba(0,0,0,.12); --blue:#0369a1; }}
    }}
    *{{box-sizing:border-box;font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,Arial}}
    body{{margin:0;background:radial-gradient(1200px 600px at 10% 0%, rgba(96,165,250,.22), transparent 55%),
                    radial-gradient(1200px 600px at 90% 0%, rgba(167,139,250,.18), transparent 55%), var(--bg);
         color:var(--text)}}
    .wrap{{max-width:1200px;margin:0 auto;padding:18px 16px}}
    .top{{position:sticky;top:0;z-index:20;background:rgba(10,15,32,.55);backdrop-filter:blur(14px);
          border-bottom:1px solid var(--border)}}
    @media (prefers-color-scheme: light){{.top{{background:rgba(255,255,255,.75)}}}}
    h1{{margin:0;font-size:20px;letter-spacing:-.02em}}
    .sub{{margin-top:6px;color:var(--muted);font-size:13px}}
    .card{{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow);overflow:hidden}}
    .grid{{display:grid;grid-template-columns:1fr;gap:12px;margin-top:14px}}
    .meta{{display:grid;grid-template-columns:1fr 1fr;gap:10px}}
    .kv{{background:var(--panel2);border:1px solid var(--border);border-radius:12px;padding:10px}}
    .k{{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}}
    .v{{margin-top:4px;font-weight:700;overflow-wrap:anywhere}}
    .pills{{display:flex;flex-wrap:wrap;gap:8px}}
    .pill{{display:flex;gap:10px;align-items:center;padding:8px 10px;border-radius:999px;border:1px solid var(--border);background:var(--panel2)}}
    .pill .k{{font-size:12px}} .pill .v{{margin:0;font-size:12px;font-weight:800}}
    .tools{{display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap}}
    input{{width:min(720px,100%);padding:10px 12px;border-radius:12px;border:1px solid var(--border);background:rgba(255,255,255,.04);color:var(--text)}}
    input::placeholder{{color:var(--muted)}}
    table{{width:100%;border-collapse:collapse}}
    th,td{{padding:10px 12px;border-bottom:1px solid var(--border);vertical-align:top}}
    th{{text-align:left;font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);background:var(--panel2)}}
    tr:hover td{{background:rgba(96,165,250,.10)}}
    .mono{{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,"Liberation Mono","Courier New",monospace;font-size:12px;overflow-wrap:anywhere}}
    .muted{{color:var(--muted)}}
    .footer{{margin-top:10px;color:var(--muted);font-size:12px}}
    a{{color:var(--blue)}}
  </style>
</head>
<body>
  <div class="top">
    <div class="wrap">
      <h1>SBOM (CycloneDX) — {escape(subject)}</h1>
      <div class="sub">{escape(bom_format)} v{escape(spec)} • Componentes: <strong>{len(norm)}</strong> • Gerado em {escape(now)}</div>
    </div>
  </div>

  <div class="wrap grid">
    <div class="card" style="padding:14px">
      <div class="meta">
        <div class="kv"><div class="k">Ferramenta</div><div class="v">{escape(tool)}</div></div>
        <div class="kv"><div class="k">Timestamp SBOM</div><div class="v">{escape(meta_ts or "-")}</div></div>
        <div class="kv"><div class="k">Serial</div><div class="v mono">{escape(serial)}</div></div>
        <div class="kv"><div class="k">Arquivo</div><div class="v mono">{escape(in_path)}</div></div>
      </div>
      <div style="margin-top:12px">
        <div class="k" style="margin-bottom:8px">Componentes por tipo</div>
        <div class="pills">{type_cards}</div>
      </div>
    </div>

    <div class="card">
      <div style="padding:14px" class="tools">
        <div>
          <div class="k">Busca</div>
          <div class="sub">Filtra por name, version, purl, cpe, type</div>
        </div>
        <input id="q" placeholder="ex: flask, deb, pypi, openssl, ubuntu..." autocomplete="off"/>
      </div>
      <div style="overflow:auto">
        <table id="t">
          <thead>
            <tr>
              <th>Type</th>
              <th>Name</th>
              <th>Version</th>
              <th>PURL</th>
              <th>CPE</th>
              <th>Licenses</th>
            </tr>
          </thead>
          <tbody>
            {rows_html}
          </tbody>
        </table>
      </div>
      <div class="footer wrap" id="count"></div>
    </div>
  </div>

  <script>
    const q = document.getElementById('q');
    const rows = Array.from(document.querySelectorAll('#t tbody tr'));
    const count = document.getElementById('count');

    function update() {{
      const s = (q.value || '').toLowerCase().trim();
      let shown = 0;
      for (const r of rows) {{
        const txt = r.innerText.toLowerCase();
        const ok = (!s) || txt.includes(s);
        r.style.display = ok ? '' : 'none';
        if (ok) shown++;
      }}
      // ✅ sem template literal pra não quebrar no Python f-string
      count.textContent = "Mostrando " + shown + " de " + rows.length + " componentes.";
    }}

    q.addEventListener('input', update);
    update();
  </script>
</body>
</html>
"""

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"OK: gerado {out_path}")

if __name__ == "__main__":
    main()