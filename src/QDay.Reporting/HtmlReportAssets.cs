// Copyright (c) Sean McDonald
// SPDX-License-Identifier: Apache-2.0

namespace QDay.Reporting;

/// <summary>
/// The style sheet and the script that <see cref="HtmlReportWriter"/> puts into every report. Both are plain ASCII, and neither holds
/// the end tag of its own element or the start of a comment, so each can be written between its tags as it is.
/// </summary>
/// <remarks>
/// The content security policy of a report names the SHA-256 hash of each text, and the writer computes the hashes from what it
/// writes, so a change here needs no second change there. A test pins both hashes: a change of a text is seen in a review.
/// </remarks>
internal static class HtmlReportAssets
{
    /// <summary>
    /// The style sheet. Light and dark colours are custom properties, the layout stacks at 900 CSS pixels and below, and nothing
    /// is loaded from another place.
    /// </summary>
    internal const string StyleSheet = """
        :root{color-scheme:light dark;
        --page:#f9f9f9;--surface:#fff;--ink:#191919;--ink2:#666;--line:#e7e7e7;--axis:#c2c2c2;--ring:rgba(11,11,11,.1);--wash:rgba(11,11,11,.035);
        --p4:#0e3d7e;--p3:#1b64be;--p2:#257de0;--p1:#519ced;--p0:#84b9f3;--px:#a3a3a3;--warn:#fbb315}
        @media screen and (prefers-color-scheme:dark){
        :root{--page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;--line:#303030;--axis:#474747;--ring:rgba(255,255,255,.1);--wash:rgba(255,255,255,.05);
        --p4:#9dc8f7;--p3:#6aabf1;--p2:#338ced;--p1:#2370cd;--p0:#1757ac;--px:#6b6b6b}
        }
        *{box-sizing:border-box}
        [hidden]{display:none!important}
        html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
        body{margin:0;background:var(--page);color:var(--ink);font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
        main{max-width:1180px;margin:0 auto;padding:28px 20px 56px}
        h1{font-size:24px;line-height:1.25;margin:0 0 4px}
        h2{font-size:18px;line-height:1.3;margin:40px 0 12px}
        h3{font-size:14px;line-height:1.5;margin:0 0 4px}
        p{margin:0 0 8px}
        a{color:inherit}
        bdi{direction:ltr;unicode-bidi:isolate;display:inline-block;max-width:100%;overflow:hidden;vertical-align:top;white-space:pre-wrap;overflow-wrap:anywhere}
        summary bdi{max-width:calc(100% - 2em)}
        svg{display:block}
        :focus-visible{outline:2px solid var(--p2);outline-offset:2px}
        .meta,.lead{color:var(--ink2)}
        .id,summary bdi{font-family:ui-monospace,"Cascadia Mono",Consolas,"Liberation Mono",monospace;font-size:13px}
        .n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
        .vh{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
        .note{margin:16px 0 0;padding:10px 14px;background:var(--surface);border:1px solid var(--ring);border-left:4px solid var(--warn);border-radius:6px}
        .tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0 0}
        .tile{min-width:0;background:var(--surface);border:1px solid var(--ring);border-radius:8px;padding:12px 16px}
        .tile dt{color:var(--ink2);font-size:13px}
        .tile dd{margin:0;color:var(--ink2);font-size:13px;overflow-wrap:anywhere}
        .tile dd.tv{color:var(--ink);font-size:28px;font-weight:600;line-height:1.25}
        .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px}
        .card{margin:0;min-width:0;background:var(--surface);border:1px solid var(--ring);border-radius:8px;padding:16px}
        .card figcaption{font-weight:600;margin:0 0 12px}
        .card details{margin:12px 0 0;font-size:13px}
        .p4{--c:var(--p4)}.p3{--c:var(--p3)}.p2{--c:var(--p2)}.p1{--c:var(--p1)}.p0{--c:var(--p0)}.px{--c:var(--px)}
        rect{fill:var(--c)}
        rect.gap{fill:var(--surface);pointer-events:none}
        .bar rect:hover,.seg rect:hover{opacity:.82}
        .sw{display:inline-block;width:10px;height:10px;margin-right:7px;border-radius:2px;
        background:var(--c);-webkit-print-color-adjust:exact;print-color-adjust:exact;forced-color-adjust:none}
        .seg{width:100%;margin:0 0 12px}
        .bar{width:100%}
        .rows{list-style:none;margin:0;padding:0}
        .rows li{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:3px 12px;padding:4px 0}
        .rows .rl{min-width:0;overflow:hidden}
        .rows .bar{grid-column:1/-1}
        .rows .rv{font-variant-numeric:tabular-nums}
        .split{width:100%;border-collapse:collapse}
        .split th{font-weight:400;text-align:left;padding:3px 12px 3px 0}
        .split td{padding:3px 0;width:1%}
        .split tr.g th{color:var(--ink2);font-size:13px;padding-top:14px}
        .panel{background:var(--surface);border:1px solid var(--ring);border-radius:8px;overflow:clip}
        .grid{width:100%;border-collapse:collapse;table-layout:fixed}
        .grid th,.grid td{padding:6px 10px;text-align:left;vertical-align:top;overflow-wrap:anywhere;border-bottom:1px solid var(--line)}
        .grid thead th{color:var(--ink2);font-size:13px;font-weight:600;white-space:nowrap;border-bottom:0;box-shadow:inset 0 -1px var(--axis)}
        .grid .n{text-align:right}
        .grid>tbody:last-child>tr:last-child>td,.grid>tbody:last-child>tr:last-child>th{border-bottom:0}
        .grid tbody th{font-weight:400}
        .card details>div{overflow-x:auto}
        .card .grid{table-layout:auto;font-size:12px}
        .card .grid th,.card .grid td{padding:3px 5px;overflow-wrap:normal}
        .card .grid thead th:first-child{white-space:normal}
        .card .grid tbody th{overflow-wrap:anywhere}
        .card .grid .n{width:1%}
        .c4 th:nth-child(1){width:13%}.c4 th:nth-child(2){width:17%}.c4 th:nth-child(3){width:22%}
        .c7 th:nth-child(2){width:13%}.c7 th:nth-child(3){width:24%}.c7 th:nth-child(4){width:10%}.c7 th:nth-child(n+5){width:9%}
        .c8 th:nth-child(2){width:11%}.c8 th:nth-child(3){width:19%}.c8 th:nth-child(4){width:10%}.c8 th:nth-child(5){width:17%}.c8 th:nth-child(n+6){width:8%}
        .c3 th:nth-child(1){width:5.5em}.c3 th:nth-child(2){width:30%}
        .c2{table-layout:auto}
        #findings>thead th:nth-child(1){width:4.5em}#findings>thead th:nth-child(2){width:8em}#findings>thead th:nth-child(3){width:5.5em}
        #findings>thead th:nth-child(4){width:7em}#findings>thead th:nth-child(6){width:16%}#findings>thead th:nth-child(7){width:9.5em}
        #findings thead th{position:sticky;top:0;z-index:1;background:var(--surface)}
        #findings>tbody>tr:first-child>td{border-bottom:0;padding-bottom:2px}
        #findings>tbody>tr.more>td{padding-top:0;padding-bottom:8px}
        #findings>tbody:hover{background:var(--wash)}
        summary{cursor:pointer;color:var(--ink2)}
        .detail{margin:8px 0 6px;padding:12px 14px;border:1px solid var(--line);border-radius:6px;background:var(--page);color:var(--ink)}
        .detail .ft{font-weight:600}
        .detail .grid{margin:10px 0 0;background:var(--surface);border:1px solid var(--line);border-radius:6px;border-collapse:separate;border-spacing:0}
        .detail p:last-child{margin:10px 0 0}
        dl.kv{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:2px 16px;margin:8px 0 0}
        dl.kv>div{display:contents}
        dl.kv dt{color:var(--ink2)}
        dl.kv dd{margin:0;min-width:0}
        th button{all:unset;cursor:pointer}
        th button::after{content:"\2195";padding-left:5px;font-size:11px;opacity:.5}
        th[aria-sort=ascending] button::after{content:"\25B2";font-size:9px;opacity:1}
        th[aria-sort=descending] button::after{content:"\25BC";font-size:9px;opacity:1}
        .filters{display:flex;flex-wrap:wrap;align-items:center;gap:8px 18px;margin:0 0 12px}
        .filters label{display:inline-flex;align-items:center;gap:6px}
        .filters fieldset{display:flex;flex-wrap:wrap;align-items:center;gap:4px 12px;border:0;margin:0;padding:0}
        .filters legend{float:left;padding:0;margin-right:10px;color:var(--ink2)}
        .filters .lb{color:var(--ink2)}
        .filters .sw{margin-right:0}
        .filters input[type=search],.filters select,.filters button{font:inherit;color:inherit;background:var(--surface);
        border:1px solid var(--axis);border-radius:6px;padding:5px 9px}
        .filters input[type=search]{width:15em}
        .filters button{cursor:pointer}
        .filters output{margin-left:auto;color:var(--ink2)}
        .rules{display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:4px 40px}
        .rule{margin:0 0 12px;max-width:75ch}
        .rule h3 span{font-weight:400;color:var(--ink2)}
        .prose{max-width:75ch}
        .prose+.panel{max-width:30em;margin:12px 0}
        #none{margin:12px 0 0;color:var(--ink2)}
        @media (min-width:1100px){.cards{grid-template-columns:2fr 3fr}}
        @media (max-width:900px){
        #findings,#findings>tbody,#findings>tbody>tr,#findings>tbody>tr>td{display:block}
        #findings>thead,#findings>tbody>tr.more>td:first-child{display:none}
        #findings>tbody{border-bottom:1px solid var(--line)}
        #findings>tbody:last-child{border-bottom:0}
        #findings>tbody>tr:first-child{display:flex;flex-wrap:wrap;gap:0 14px;padding:8px 12px 0}
        #findings>tbody>tr:first-child>td{padding:0;min-width:0;max-width:100%}
        #findings>tbody>tr:first-child>td:nth-child(5){order:-1;flex-basis:100%;font-weight:600}
        #findings>tbody>tr:first-child>td:nth-child(1)::before{content:"#"}
        #findings>tbody>tr:first-child>td:nth-child(3)::before{content:"Score ";color:var(--ink2)}
        #findings>tbody>tr.more>td{padding:2px 12px 8px;border-bottom:0}
        .wide{overflow-x:auto}
        .wide .c4{min-width:800px}.wide .c7,.wide .c8{min-width:1000px}
        }
        @media (max-width:600px){main{padding:20px 12px 40px}}
        @media print{
        :root{color-scheme:light}
        body{background:#fff}
        main{max-width:none;padding:0}
        .filters,#none{display:none!important}
        th button::after{content:none}
        #findings thead th{position:static}
        .card,.tile,.rule,#findings>tbody{break-inside:avoid}
        h2{break-after:avoid}
        }
        """;

    /// <summary>
    /// The script: sorting and filtering of the findings table. The report is complete without it. It reads and writes text with
    /// <c>textContent</c> and never builds markup.
    /// </summary>
    internal const string Script = """
        (() => {
          'use strict';
          // Sorting and filtering of the findings table. The report is complete without this script: it only reorders and hides
          // what the document already holds. It reads text with textContent and writes text with textContent, never markup.
          const table = document.getElementById('findings');
          const filters = document.getElementById('filters');
          if (!table || !filters) {
            return;
          }

          const items = Array.from(table.tBodies, (body, rank) => ({
            body,
            rank,
            cells: body.rows[0].cells,
            text: body.textContent.toLowerCase(),
          }));
          const heads = Array.from(table.tHead.rows[0].cells);
          const search = document.getElementById('f-text');
          const boxes = Array.from(filters.querySelectorAll('input[type=checkbox]'));
          const exposure = document.getElementById('f-exposure');
          const fixer = document.getElementById('f-fixer');
          const count = document.getElementById('f-count');
          const none = document.getElementById('none');
          const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });

          const sortBy = (column, direction) => {
            const kind = heads[column].dataset.sort;
            const key = (item) => (kind === 'p' ? item.body.dataset.p : item.cells[column].textContent);
            items.sort((a, b) => {
              const x = key(a);
              const y = key(b);
              let order;
              if (kind === 't') {
                // A missing value is last in both directions.
                if ((x === '-') !== (y === '-')) {
                  return x === '-' ? 1 : -1;
                }
                order = collator.compare(x, y);
              } else {
                order = Number(x) - Number(y);
              }
              return direction * order || a.rank - b.rank;
            });
            const sorted = document.createDocumentFragment();
            for (const item of items) {
              sorted.appendChild(item.body);
            }
            table.appendChild(sorted);
            heads.forEach((head, index) => {
              if (index === column) {
                head.setAttribute('aria-sort', direction > 0 ? 'ascending' : 'descending');
              } else {
                head.removeAttribute('aria-sort');
              }
            });
          };

          heads.forEach((head, column) => {
            if (!head.dataset.sort) {
              return;
            }
            const button = document.createElement('button');
            button.type = 'button';
            button.textContent = head.textContent;
            head.textContent = '';
            head.appendChild(button);
            button.addEventListener('click', () => {
              const current = head.getAttribute('aria-sort');
              const first = head.dataset.first === 'd' ? -1 : 1;
              sortBy(column, current === 'ascending' ? -1 : current === 'descending' ? 1 : first);
            });
          });
          heads[0].setAttribute('aria-sort', 'ascending');

          const apply = () => {
            const text = search.value.trim().toLowerCase();
            const off = new Set(boxes.filter((box) => !box.checked).map((box) => box.value));
            let shown = 0;
            for (const item of items) {
              const data = item.body.dataset;
              const show = !off.has(data.p)
                && (exposure.value === '' || data.e === exposure.value)
                && (fixer.value === '' || data.r === fixer.value)
                && (text === '' || item.text.includes(text));
              item.body.hidden = !show;
              shown += show ? 1 : 0;
            }
            const all = items.length + (items.length === 1 ? ' finding' : ' findings');
            count.textContent = shown === items.length ? all : shown + ' of ' + all;
            none.hidden = shown !== 0;
          };

          search.addEventListener('input', apply);
          for (const control of [...boxes, exposure, fixer]) {
            control.addEventListener('change', apply);
          }
          document.getElementById('f-clear').addEventListener('click', () => {
            search.value = '';
            exposure.value = '';
            fixer.value = '';
            for (const box of boxes) {
              box.checked = true;
            }
            apply();
          });
          const openAll = (open) => {
            for (const item of items) {
              if (!open || !item.body.hidden) {
                item.body.querySelector('details').open = open;
              }
            }
          };
          document.getElementById('f-open').addEventListener('click', () => openAll(true));
          document.getElementById('f-close').addEventListener('click', () => openAll(false));

          filters.hidden = false;
          apply();
        })();
        """;
}
