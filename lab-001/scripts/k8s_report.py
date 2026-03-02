#!/usr/bin/env python3
import re
import sys
import html
import datetime
from pathlib import Path
from collections import Counter

SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease", "local-path-storage"}

def parse_sections(text: str):
    lines = text.splitlines()
    sections = []
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if line.endswith("Assessment"):
            name = line
            j = i + 1
            while j < len(lines) and not lines[j].startswith("┌"):
                j += 1
            if j >= len(lines):
                i += 1
                continue
            k = j
            while k < len(lines) and not lines[k].startswith("└"):
                k += 1
            if k < len(lines):
                table_lines = lines[j:k+1]
                sections.append((name, "\n".join(table_lines)))
                i = k + 1
                continue
        i += 1
    return sections

def parse_table(table_text: str):
    rows = []
    for ln in table_text.splitlines():
        if not ln.startswith("│"):
            continue
        parts = [p.strip() for p in ln.split("│")[1:-1]]
        if len(parts) < 3:
            continue

        header_join = " ".join(parts).lower()
        if "namespace" in header_join and "resource" in header_join:
            continue
        if all(p in ("", "C", "H", "M", "L", "U") for p in parts):
            continue
        if not re.search(r"\d", " ".join(parts[2:])):
            continue

        ns = parts[0]
        res = parts[1]

        counts = []
        for p in parts[2:]:
            p = p.strip()
            if p == "":
                counts.append(0)
            else:
                try:
                    counts.append(int(p))
                except:
                    counts.append(0)

        rows.append((ns, res, counts))
    return rows

def sum_counts(rows):
    total = []
    for _, _, counts in rows:
        if not total:
            total = [0]*len(counts)
        for i, v in enumerate(counts):
            total[i] += v
    return total

def max_ch_from_counts(counts):
    # conta o maior Critical/High que aparecer no row (considera qualquer posição)
    c = 0
    h = 0
    # geralmente o padrão é: [V_C,V_H,M_C,M_H,S_C,S_H] ou [C,H] (RBAC)
    if len(counts) >= 2:
        # pega todos pares (0,1), (2,3), (4,5)...
        for i in range(0, len(counts), 2):
            c = max(c, counts[i] if i < len(counts) else 0)
            h = max(h, counts[i+1] if i+1 < len(counts) else 0)
    elif len(counts) == 1:
        c = counts[0]
    return c, h

def main():
    if len(sys.argv) < 3:
        print("Uso: scripts/k8s_report.py reports/trivy-k8s.txt reports/trivy-k8s.html", file=sys.stderr)
        sys.exit(2)

    in_path = Path(sys.argv[1])
    out_path = Path(sys.argv[2])

    text = in_path.read_text(encoding="utf-8", errors="replace")
    now = datetime.datetime.now().isoformat(timespec="seconds")

    m = re.search(r'K8s="([^"]+)"', text)
    context = m.group(1) if m else "k8s"

    sections_raw = parse_sections(text)

    parsed = []
    all_namespaces = set()
    for name, table in sections_raw:
        rows = parse_table(table)
        for ns, _, _ in rows:
            all_namespaces.add(ns)
        parsed.append((name, rows))

    # Totais por seção + total geral (somando só C/H “principais” por tabela)
    sec_summaries = []
    total_crit = 0
    total_high = 0
    for name, rows in parsed:
        tot = sum_counts(rows)
        # pega os dois primeiros (C/H) se existirem
        c = tot[0] if len(tot) > 0 else 0
        h = tot[1] if len(tot) > 1 else 0
        total_crit += c
        total_high += h
        sec_summaries.append((name, c, h, len(rows)))

    namespaces_sorted = sorted(all_namespaces)

    def badge(label, value, cls):
        return f"<span class='badge {cls}'><span class='b'>{html.escape(label)}</span><span class='n'>{value}</span></span>"

    def row_class(counts):
        c, h = max_ch_from_counts(counts)
        if c > 0:
            return "row-critical"
        if h > 0:
            return "row-high"
        return ""

    def section_table(name, rows):
        if not rows:
            return f"""
              <div class="card">
                <div class="card-h">
                  <div class="h">{html.escape(name)}</div>
                  <div class="sub">Sem linhas detectadas (ou output diferente do esperado)</div>
                </div>
              </div>
            """

        counts_len = len(rows[0][2])
        is_rbac = (counts_len <= 2)

        if is_rbac:
            head = """
              <tr>
                <th>Namespace</th>
                <th>Resource</th>
                <th>RBAC Critical</th>
                <th>RBAC High</th>
              </tr>
            """
            body = []
            for ns, res, counts in rows:
                c = counts[0] if len(counts) > 0 else 0
                h = counts[1] if len(counts) > 1 else 0
                body.append(f"""
                  <tr class="{row_class(counts)}" data-ns="{html.escape(ns)}" data-system="{str(ns in SYSTEM_NAMESPACES).lower()}">
                    <td class="mono">{html.escape(ns)}</td>
                    <td>{html.escape(res)}</td>
                    <td>{badge("C", c, "crit")}</td>
                    <td>{badge("H", h, "high")}</td>
                  </tr>
                """)
        else:
            head = """
              <tr>
                <th>Namespace</th>
                <th>Resource</th>
                <th>Vuln</th>
                <th>Misconf</th>
                <th>Secrets</th>
              </tr>
            """
            body = []
            for ns, res, counts in rows:
                v_c = counts[0] if len(counts) > 0 else 0
                v_h = counts[1] if len(counts) > 1 else 0
                m_c = counts[2] if len(counts) > 2 else 0
                m_h = counts[3] if len(counts) > 3 else 0
                s_c = counts[4] if len(counts) > 4 else 0
                s_h = counts[5] if len(counts) > 5 else 0
                body.append(f"""
                  <tr class="{row_class(counts)}" data-ns="{html.escape(ns)}" data-system="{str(ns in SYSTEM_NAMESPACES).lower()}">
                    <td class="mono">{html.escape(ns)}</td>
                    <td>{html.escape(res)}</td>
                    <td class="stack">
                      {badge("C", v_c, "crit")}
                      {badge("H", v_h, "high")}
                    </td>
                    <td class="stack">
                      {badge("C", m_c, "crit")}
                      {badge("H", m_h, "high")}
                    </td>
                    <td class="stack">
                      {badge("C", s_c, "crit")}
                      {badge("H", s_h, "high")}
                    </td>
                  </tr>
                """)

        return f"""
          <div class="card section" data-section="{html.escape(name)}">
            <div class="card-h">
              <div class="h">{html.escape(name)}</div>
              <div class="sub">Context: <span class="mono">{html.escape(context)}</span></div>
            </div>
            <div class="table-wrap">
              <table>
                <thead>{head}</thead>
                <tbody>
                  {''.join(body)}
                </tbody>
              </table>
            </div>
          </div>
        """

    summary_cards = []
    # card geral
    summary_cards.append(f"""
      <div class="sum-card">
        <div class="k">Total (C/H)</div>
        <div class="v">Cluster inteiro</div>
        <div class="sum-badges">
          {badge("C", total_crit, "crit")}
          {badge("H", total_high, "high")}
        </div>
      </div>
    """)
    for name, c, h, nrows in sec_summaries:
        summary_cards.append(f"""
          <div class="sum-card">
            <div class="k">{html.escape(name)}</div>
            <div class="v">{nrows} recursos</div>
            <div class="sum-badges">
              {badge("C", c, "crit")}
              {badge("H", h, "high")}
            </div>
          </div>
        """)

    ns_options = "\n".join([f"<option value='{html.escape(ns)}'>{html.escape(ns)}</option>" for ns in namespaces_sorted])

    html_out = f"""<!doctype html>
<html lang="pt-br">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>Trivy K8s Report — {html.escape(context)}</title>
  <style>
    :root{{
      --bg:#0b1020;
      --panel: rgba(255,255,255,.06);
      --panel2: rgba(255,255,255,.10);
      --border: rgba(255,255,255,.12);
      --text: rgba(255,255,255,.92);
      --muted: rgba(255,255,255,.70);
      --shadow: 0 14px 40px rgba(0,0,0,.35);
      --radius: 16px;

      --crit:#ef4444;
      --high:#fb923c;
      --blue:#60a5fa;
    }}
    @media (prefers-color-scheme: light) {{
      :root{{
        --bg:#f6f7fb;
        --panel: rgba(0,0,0,.05);
        --panel2: rgba(0,0,0,.08);
        --border: rgba(0,0,0,.12);
        --text: rgba(0,0,0,.88);
        --muted: rgba(0,0,0,.60);
        --shadow: 0 14px 40px rgba(0,0,0,.12);
        --blue:#0369a1;
      }}
    }}
    *{{box-sizing:border-box;font-family: ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,Arial;}}
    body{{
      margin:0;
      color:var(--text);
      background:
        radial-gradient(1200px 600px at 10% 0%, rgba(96,165,250,.22), transparent 55%),
        radial-gradient(1200px 600px at 90% 0%, rgba(167,139,250,.18), transparent 55%),
        var(--bg);
      min-height:100vh;
    }}

    .top{{
      position:sticky; top:0; z-index:20;
      backdrop-filter: blur(14px);
      background: rgba(10,15,32,.55);
      border-bottom:1px solid var(--border);
    }}
    @media (prefers-color-scheme: light){{.top{{background: rgba(255,255,255,.75);}}}}
    .wrap{{max-width:1200px;margin:0 auto;padding:16px}}
    h1{{margin:0;font-size:18px;letter-spacing:-.02em}}
    .sub{{margin-top:6px;color:var(--muted);font-size:13px}}

    .tools{{display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin-top:12px}}
    .tools-left{{display:flex;gap:10px;align-items:center;flex-wrap:wrap}}
    input, select{{
      padding:10px 12px;
      border-radius: 12px;
      border:1px solid var(--border);
      background: rgba(255,255,255,.04);
      color: var(--text);
      outline: none;
    }}
    select{{min-width: 220px}}
    input{{width:min(520px,100%)}}
    input::placeholder{{color:var(--muted)}}
    label{{display:flex;gap:8px;align-items:center;color:var(--muted);font-size:13px}}

    .summary{{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-top:14px}}
    @media (max-width: 980px){{.summary{{grid-template-columns:1fr 1fr}}}}
    @media (max-width: 680px){{.summary{{grid-template-columns:1fr}}}}

    .sum-card{{
      background: var(--panel);
      border:1px solid var(--border);
      border-radius: var(--radius);
      box-shadow: var(--shadow);
      padding: 12px;
    }}
    .sum-card .k{{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}}
    .sum-card .v{{margin-top:6px;font-weight:900}}
    .sum-badges{{margin-top:10px;display:flex;gap:8px;flex-wrap:wrap}}

    .card{{
      margin-top: 14px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      box-shadow: var(--shadow);
      overflow:hidden;
    }}
    .card-h{{padding:12px 14px;border-bottom:1px solid var(--border);background: var(--panel2)}}
    .h{{font-weight:900;letter-spacing:-.02em}}
    .mono{{font-family: ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,"Liberation Mono","Courier New",monospace}}

    .table-wrap{{overflow:auto}}
    table{{width:100%;border-collapse:collapse}}
    th,td{{padding:10px 12px;border-bottom:1px solid var(--border);vertical-align:top}}
    th{{text-align:left;font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}}
    tr:hover td{{background: rgba(96,165,250,.10)}}

    .stack{{display:flex;gap:8px;flex-wrap:wrap}}
    .badge{{
      display:inline-flex;align-items:center;gap:8px;
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: rgba(255,255,255,.05);
      font-size: 12px;
      font-weight: 900;
    }}
    .badge .b{{opacity:.85}}
    .badge.crit{{border-color: color-mix(in srgb, var(--crit) 40%, var(--border)); background: color-mix(in srgb, var(--crit) 18%, transparent);}}
    .badge.high{{border-color: color-mix(in srgb, var(--high) 40%, var(--border)); background: color-mix(in srgb, var(--high) 18%, transparent);}}

    .row-critical td{{background: color-mix(in srgb, var(--crit) 10%, transparent);}}
    .row-high td{{background: color-mix(in srgb, var(--high) 10%, transparent);}}

    .footer{{margin-top:10px;color:var(--muted);font-size:12px}}
  </style>
</head>
<body>
  <div class="top">
    <div class="wrap">
      <h1>Trivy K8s Report — <span class="mono">{html.escape(context)}</span></h1>
      <div class="sub">Gerado em {html.escape(now)} • origem: {html.escape(str(in_path))}</div>

      <div class="tools">
        <div class="tools-left">
          <input id="q" placeholder="buscar por namespace/recurso..." autocomplete="off"/>
          <select id="ns">
            <option value="">Todos namespaces</option>
            {ns_options}
          </select>
          <label><input type="checkbox" id="showSystem"/> mostrar system namespaces</label>
        </div>
      </div>

      <div class="summary">
        {''.join(summary_cards)}
      </div>
    </div>
  </div>

  <div class="wrap" id="content">
    {''.join(section_table(name, rows) for name, rows in parsed)}
    <div class="footer" id="count"></div>
  </div>

  <script>
    const q = document.getElementById('q');
    const nsSel = document.getElementById('ns');
    const showSystem = document.getElementById('showSystem');
    const sections = Array.from(document.querySelectorAll('.section'));
    const count = document.getElementById('count');

    function isSystemRow(tr) {{
      return (tr.getAttribute('data-system') || 'false') === 'true';
    }}

    function update() {{
      const s = (q.value || '').toLowerCase().trim();
      const ns = (nsSel.value || '').trim();
      const allowSystem = showSystem.checked;

      let shownRows = 0;
      let totalRows = 0;

      sections.forEach(sec => {{
        const rows = Array.from(sec.querySelectorAll('tbody tr'));
        let anyVisible = false;

        rows.forEach(r => {{
          totalRows += 1;

          const rowNs = (r.getAttribute('data-ns') || '');
          const txt = r.innerText.toLowerCase();

          const okText = (!s) || txt.includes(s);
          const okNs = (!ns) || rowNs === ns;
          const okSys = allowSystem || !isSystemRow(r);

          const ok = okText && okNs && okSys;

          r.style.display = ok ? '' : 'none';
          if (ok) {{
            shownRows += 1;
            anyVisible = true;
          }}
        }});

        sec.style.display = anyVisible ? '' : 'none';
      }});

      count.textContent = "Mostrando " + shownRows + " de " + totalRows + " recursos (após filtros).";
    }}

    q.addEventListener('input', update);
    nsSel.addEventListener('change', update);
    showSystem.addEventListener('change', update);

    // padrão: esconder namespaces de sistema
    showSystem.checked = false;
    update();
  </script>
</body>
</html>
"""

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_out, encoding="utf-8")
    print(f"OK: gerado {out_path}")

if __name__ == "__main__":
    main()