<!DOCTYPE html>
<html>
  <head>
    <meta http-equiv="Content-Type" content="text/html; charset=utf-8">
{{- if . }}
    <style>
      :root{
        --bg: #0b1020;
        --bg2: #0d1633;
        --panel: rgba(255,255,255,.06);
        --panel2: rgba(255,255,255,.10);
        --border: rgba(255,255,255,.12);
        --text: rgba(255,255,255,.92);
        --muted: rgba(255,255,255,.70);
        --shadow: 0 14px 40px rgba(0,0,0,.35);
        --radius: 14px;

        --low: #22c55e;
        --med: #facc15;
        --high:#fb923c;
        --crit:#ef4444;
        --unk:#94a3b8;
        --blue:#60a5fa;
      }

      @media (prefers-color-scheme: light) {
        :root{
          --bg: #f6f7fb;
          --bg2: #ffffff;
          --panel: rgba(0,0,0,.05);
          --panel2: rgba(0,0,0,.08);
          --border: rgba(0,0,0,.12);
          --text: rgba(0,0,0,.88);
          --muted: rgba(0,0,0,.60);
          --shadow: 0 14px 40px rgba(0,0,0,.12);

          --low: #16a34a;
          --med: #ca8a04;
          --high:#ea580c;
          --crit:#dc2626;
          --unk:#64748b;
          --blue:#0369a1;
        }
      }

      * { box-sizing: border-box; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial, "Apple Color Emoji","Segoe UI Emoji"; }
      body{
        margin:0;
        color: var(--text);
        background:
          radial-gradient(1200px 600px at 10% 0%, rgba(96,165,250,.22), transparent 55%),
          radial-gradient(1200px 600px at 90% 0%, rgba(167,139,250,.18), transparent 55%),
          linear-gradient(180deg, var(--bg), var(--bg2));
        min-height: 100vh;
      }

      /* Header */
      .topbar{
        position: sticky;
        top:0;
        z-index: 30;
        backdrop-filter: blur(14px);
        -webkit-backdrop-filter: blur(14px);
        background: rgba(10, 15, 32, .55);
        border-bottom: 1px solid var(--border);
      }
      @media (prefers-color-scheme: light){
        .topbar{ background: rgba(255,255,255,.75); }
      }
      .wrap{
        max-width: 1180px;
        margin: 0 auto;
        padding: 18px 16px;
      }
      .title{
        display:flex;
        flex-direction: column;
        gap: 6px;
      }
      h1{
        margin:0;
        font-size: 22px;
        letter-spacing: -0.02em;
        font-weight: 800;
      }
      .subtitle{
        color: var(--muted);
        font-size: 13px;
      }

      /* Cards */
      .card{
        background: var(--panel);
        border: 1px solid var(--border);
        border-radius: var(--radius);
        box-shadow: var(--shadow);
        overflow: hidden;
      }
      .card + .card { margin-top: 14px; }

      /* Tables */
      table{
        width:100%;
        border-collapse: collapse;
      }
      th, td{
        padding: 10px 12px;
        border-bottom: 1px solid var(--border);
        vertical-align: top;
        white-space: nowrap;
      }
      td{ color: var(--text); }
      .muted{ color: var(--muted); }

      /* Section headers */
      .group-header th{
        font-size: 14px;
        letter-spacing: .06em;
        text-transform: uppercase;
        background: var(--panel2);
        border-bottom: 1px solid var(--border);
      }
      .sub-header th{
        font-size: 12px;
        letter-spacing: .06em;
        text-transform: uppercase;
        color: var(--muted);
        background: rgba(255,255,255,.03);
      }

      /* Column tweaks */
      td.pkg-name, td.pkg-version, td.misconf-type, td.misconf-check { font-weight: 650; }
      td.link, td.links { white-space: normal; }

      /* Severity badge */
      .severity{
        text-align:center;
        font-weight: 800;
        font-size: 12px;
        border-radius: 999px;
        padding: 4px 10px;
        display: inline-block;
        min-width: 92px;
        border: 1px solid var(--border);
        background: var(--panel2);
      }

      .severity-LOW   .severity{ color: #052e16; background: color-mix(in srgb, var(--low) 35%, transparent); border-color: color-mix(in srgb, var(--low) 40%, var(--border)); }
      .severity-MEDIUM .severity{ color: #3b2f00; background: color-mix(in srgb, var(--med) 35%, transparent); border-color: color-mix(in srgb, var(--med) 40%, var(--border)); }
      .severity-HIGH  .severity{ color: #3b1700; background: color-mix(in srgb, var(--high) 35%, transparent); border-color: color-mix(in srgb, var(--high) 40%, var(--border)); }
      .severity-CRITICAL .severity{ color: #3b0000; background: color-mix(in srgb, var(--crit) 35%, transparent); border-color: color-mix(in srgb, var(--crit) 40%, var(--border)); }
      .severity-UNKNOWN .severity{ color: #0b1020; background: color-mix(in srgb, var(--unk) 35%, transparent); border-color: color-mix(in srgb, var(--unk) 40%, var(--border)); }

      /* Row highlight by severity (subtle) */
      .severity-LOW    { background: color-mix(in srgb, var(--low) 10%, transparent); }
      .severity-MEDIUM { background: color-mix(in srgb, var(--med) 10%, transparent); }
      .severity-HIGH   { background: color-mix(in srgb, var(--high) 10%, transparent); }
      .severity-CRITICAL { background: color-mix(in srgb, var(--crit) 10%, transparent); }
      .severity-UNKNOWN { background: color-mix(in srgb, var(--unk) 10%, transparent); }

      tbody tr:hover td{
        background: rgba(96,165,250,.10);
      }

      /* Links */
      a{ color: var(--blue); text-decoration: none; word-break: break-word; }
      a:hover{ text-decoration: underline; }

      .links a,
      .links[data-more-links=on] a { display:block; padding: 2px 0; }
      .links[data-more-links=off] a:nth-of-type(1n+5) { display:none; }
      a.toggle-more-links { cursor:pointer; font-weight: 700; margin-top: 6px; opacity: .9; }

      /* “No findings” row */
      .empty-row th{
        background: transparent;
        color: var(--muted);
        text-align: left;
        font-weight: 600;
      }

      /* Responsive */
      @media (max-width: 980px){
        th, td{ padding: 10px 10px; }
        .severity{ min-width: 82px; }
      }
      @media (max-width: 720px){
        .wrap{ padding: 14px 12px; }
        h1{ font-size: 18px; }
        table, thead, tbody, th, td, tr { display:block; }
        tr.group-header, tr.sub-header{ display:block; }
        th{ border-bottom: 1px solid var(--border); }
        td{
          border-bottom: 1px solid var(--border);
          white-space: normal;
        }
        .sub-header{ display:none; }
        tbody tr td:first-of-type{ padding-top: 12px; }
      }
    </style>

    <title>{{- escapeXML ( index . 0 ).Target }} - Trivy Report - {{ now }} </title>
    <script>
      window.onload = function() {
        document.querySelectorAll('td.links').forEach(function(linkCell) {
          var links = [].concat.apply([], linkCell.querySelectorAll('a'));
          [].sort.apply(links, function(a, b) {
            return a.href > b.href ? 1 : -1;
          });
          links.forEach(function(link, idx) {
            if (links.length > 3 && 3 === idx) {
              var toggleLink = document.createElement('a');
              toggleLink.innerText = "Mostrar mais links";
              toggleLink.href = "#toggleMore";
              toggleLink.setAttribute("class", "toggle-more-links");
              linkCell.appendChild(toggleLink);
            }
            linkCell.appendChild(link);
          });
        });

        document.querySelectorAll('a.toggle-more-links').forEach(function(toggleLink) {
          toggleLink.onclick = function() {
            var expanded = toggleLink.parentElement.getAttribute("data-more-links");
            toggleLink.parentElement.setAttribute("data-more-links", "on" === expanded ? "off" : "on");
            toggleLink.innerText = ("on" === expanded) ? "Mostrar mais links" : "Mostrar menos links";
            return false;
          };
        });
      };
    </script>
  </head>

  <body>
    <div class="topbar">
      <div class="wrap">
        <div class="title">
          <h1>{{- escapeXML ( index . 0 ).Target }} <span class="muted">— Trivy Report</span></h1>
          <div class="subtitle">{{ now }}</div>
        </div>
      </div>
    </div>

    <div class="wrap">
      <div class="card">
        <table>
        {{- range . }}
          <tr class="group-header"><th colspan="6">{{ .Type | toString | escapeXML }}</th></tr>

          {{- if (eq (len .Vulnerabilities) 0) }}
          <tr class="empty-row"><th colspan="6">✅ No Vulnerabilities found</th></tr>
          {{- else }}
          <tr class="sub-header">
            <th>Package</th>
            <th>Vulnerability ID</th>
            <th>Severity</th>
            <th>Installed Version</th>
            <th>Fixed Version</th>
            <th>Links</th>
          </tr>
            {{- range .Vulnerabilities }}
          <tr class="severity-{{ escapeXML .Vulnerability.Severity }}">
            <td class="pkg-name">{{ escapeXML .PkgName }}</td>
            <td>{{ escapeXML .VulnerabilityID }}</td>
            <td><span class="severity">{{ escapeXML .Vulnerability.Severity }}</span></td>
            <td class="pkg-version">{{ escapeXML .InstalledVersion }}</td>
            <td>{{ escapeXML .FixedVersion }}</td>
            <td class="links" data-more-links="off">
              {{- range .Vulnerability.References }}
              <a href={{ escapeXML . | printf "%q" }}>{{ escapeXML . }}</a>
              {{- end }}
            </td>
          </tr>
            {{- end }}
          {{- end }}

          {{- if (eq (len .Misconfigurations ) 0) }}
          <tr class="empty-row"><th colspan="6">✅ No Misconfigurations found</th></tr>
          {{- else }}
          <tr class="sub-header">
            <th>Type</th>
            <th>Misconf ID</th>
            <th>Check</th>
            <th>Severity</th>
            <th>Message</th>
          </tr>
            {{- range .Misconfigurations }}
          <tr class="severity-{{ escapeXML .Severity }}">
            <td class="misconf-type">{{ escapeXML .Type }}</td>
            <td>{{ escapeXML .ID }}</td>
            <td class="misconf-check">{{ escapeXML .Title }}</td>
            <td><span class="severity">{{ escapeXML .Severity }}</span></td>
            <td class="link" data-more-links="off" style="white-space:normal;">
              {{ escapeXML .Message }}
              <br>
              <a href={{ escapeXML .PrimaryURL | printf "%q" }}>{{ escapeXML .PrimaryURL }}</a>
              </br>
            </td>
          </tr>
            {{- end }}
          {{- end }}

        {{- end }}
        </table>
      </div>
    </div>
{{- else }}
  </head>
  <body>
    <h1>Trivy Returned Empty Report</h1>
{{- end }}
  </body>
</html>