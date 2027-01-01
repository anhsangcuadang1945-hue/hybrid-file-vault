'use strict';

/**
 * Bộ vẽ biểu đồ vector SVG thuần 100% ngoại tuyến cho Tab 4C (Đo kiểm Hiệu năng TV2).
 * Không dùng bất kỳ CDN hay thư viện ngoài nào, tự động thích ứng giao diện Sáng/Tối qua CSS variables.
 */
(function attachVaultCharts(globalScope) {
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const ALGO_STYLES = {
    'DES-CBC': { color: '#f59e0b', dash: '' },
    '3-DES-CBC': { color: '#ef4444', dash: '' },
    'AES-128-GCM': { color: '#38bdf8', dash: '' },
    'AES-256-GCM': { color: '#10b981', dash: '' },
  };

  function el(tag, attrs = {}, textContent = null) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v !== undefined && v !== null) {
        node.setAttribute(k, String(v));
      }
    }
    if (textContent !== null) {
      node.textContent = String(textContent);
    }
    return node;
  }

  function formatMsCompact(val) {
    if (!Number.isFinite(val)) return '0';
    if (val >= 100) return `${val.toFixed(1)}`;
    if (val >= 1) return `${val.toFixed(2)}`;
    if (val >= 0.01) return `${val.toFixed(3)}`;
    return `${val.toFixed(4)}`;
  }

  function formatMsPrecise(val) {
    if (!Number.isFinite(val)) return '0 ms';
    if (val >= 1) return `${val.toFixed(3)} ms`;
    if (val >= 0.001) return `${val.toFixed(4)} ms`;
    return `${val.toFixed(6)} ms`;
  }

  function clearContainer(container) {
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }
  }

  function niceLinearTicks(maxVal, count = 5) {
    const safeMax = Math.max(maxVal, 1);
    const rawStep = safeMax / count;
    const mag = 10 ** Math.floor(Math.log10(rawStep));
    const norm = rawStep / mag;
    let niceNorm = 1;
    if (norm <= 1) niceNorm = 1;
    else if (norm <= 2) niceNorm = 2;
    else if (norm <= 5) niceNorm = 5;
    else niceNorm = 10;
    const step = niceNorm * mag;
    const top = Math.ceil(safeMax / step) * step;
    const ticks = [];
    for (let v = 0; v <= top + step * 0.001; v += step) {
      ticks.push(Number(v.toFixed(6)));
    }
    return { min: 0, max: top, ticks };
  }

  function buildLogRange(values) {
    const positives = values.filter((v) => Number.isFinite(v) && v > 0);
    const minVal = positives.length > 0 ? Math.min(...positives) : 1e-4;
    const maxVal = positives.length > 0 ? Math.max(...positives) : 1;
    const minExp = Math.floor(Math.log10(minVal * 0.5));
    const maxExp = Math.ceil(Math.log10(maxVal * 2.5));
    const safeMaxExp = maxExp <= minExp ? minExp + 1 : maxExp;
    const ticks = [];
    for (let e = minExp; e <= safeMaxExp; e += 1) {
      ticks.push({ exp: e, val: 10 ** e });
    }
    return { minExp, maxExp: safeMaxExp, ticks };
  }

  function formatPow10Label(exp) {
    if (exp === 0) return '1';
    if (exp === 1) return '10';
    if (exp === 2) return '100';
    if (exp === 3) return '1000';
    if (exp === 4) return '10000';
    if (exp === -1) return '0.1';
    if (exp === -2) return '0.01';
    if (exp === -3) return '0.001';
    if (exp === -4) return '0.0001';
    return `1e${exp}`;
  }

  /**
   * Biểu đồ 1: 2 khung song song (Mã hóa & Giải mã) cho 4 thuật toán đối xứng across sizes.
   */
  function renderSymmetricSpeedChart(container, fileBenchmarks, options = {}) {
    clearContainer(container);
    if (!Array.isArray(fileBenchmarks) || fileBenchmarks.length === 0) {
      return;
    }

    const scale = options.scale === 'log' ? 'log' : 'linear';
    const sizes = [...new Set(fileBenchmarks.map((r) => Number(r.size_mb)))].sort((a, b) => a - b);
    const algorithms = ['DES-CBC', '3-DES-CBC', 'AES-128-GCM', 'AES-256-GCM'].filter((alg) =>
      fileBenchmarks.some((r) => r.algorithm === alg)
    );

    const width = 980;
    const height = 400;
    const svg = el('svg', {
      viewBox: `0 0 ${width} ${height}`,
      role: 'img',
      'aria-label': 'Biểu đồ hiệu năng mã hóa và giải mã đối xứng theo kích thước tệp',
    });

    svg.appendChild(
      el('rect', {
        x: 0,
        y: 0,
        width,
        height,
        rx: 10,
        fill: 'var(--chart-bg)',
        stroke: 'var(--border)',
      })
    );

    // Unified top legend
    const legendY = 24;
    const legendStartX = 240;
    algorithms.forEach((alg, idx) => {
      const style = ALGO_STYLES[alg] || { color: '#94a3b8' };
      const gx = legendStartX + idx * 135;
      svg.appendChild(
        el('line', {
          x1: gx,
          y1: legendY,
          x2: gx + 20,
          y2: legendY,
          stroke: style.color,
          'stroke-width': 3,
          'stroke-linecap': 'round',
        })
      );
      svg.appendChild(
        el('circle', {
          cx: gx + 10,
          cy: legendY,
          r: 4,
          fill: style.color,
        })
      );
      svg.appendChild(
        el(
          'text',
          {
            x: gx + 26,
            y: legendY + 4,
            fill: 'var(--chart-title)',
            'font-size': 12,
            'font-weight': 700,
          },
          alg
        )
      );
    });

    const panels = [
      {
        title: `Thời gian Mã hóa (${scale === 'log' ? 'Log10 ms' : 'ms'})`,
        field: 'encrypt_ms',
        offsetX: 16,
      },
      {
        title: `Thời gian Giải mã (${scale === 'log' ? 'Log10 ms' : 'ms'})`,
        field: 'decrypt_ms',
        offsetX: 498,
      },
    ];

    const panelW = 466;
    const padL = 68;
    const padR = 24;
    const padT = 66;
    const padB = 54;
    const plotW = panelW - padL - padR;
    const plotH = height - padT - padB;

    const allVals = fileBenchmarks.flatMap((r) => [Number(r.encrypt_ms), Number(r.decrypt_ms)]);
    const linearRange = niceLinearTicks(Math.max(...allVals, 1), 5);
    const logRange = buildLogRange(allVals);

    function mapY(val) {
      if (scale === 'log') {
        const clamped = Math.max(val, 10 ** logRange.minExp);
        const exp = Math.log10(clamped);
        const ratio = (exp - logRange.minExp) / (logRange.maxExp - logRange.minExp);
        return padT + plotH * (1 - ratio);
      }
      const ratio = Math.max(0, val) / linearRange.max;
      return padT + plotH * (1 - ratio);
    }

    function mapX(sizeIdx, offsetX) {
      const base = offsetX + padL;
      if (sizes.length <= 1) {
        return base + plotW / 2;
      }
      return base + (sizeIdx / (sizes.length - 1)) * plotW;
    }

    panels.forEach((panel) => {
      const g = el('g');

      // Panel title
      g.appendChild(
        el(
          'text',
          {
            x: panel.offsetX + padL + plotW / 2,
            y: 52,
            'text-anchor': 'middle',
            fill: 'var(--chart-title)',
            'font-size': 13.5,
            'font-weight': 700,
          },
          panel.title
        )
      );

      // Horizontal grid & Y labels
      if (scale === 'log') {
        logRange.ticks.forEach((tick) => {
          const y = mapY(tick.val);
          g.appendChild(
            el('line', {
              x1: panel.offsetX + padL,
              y1: y,
              x2: panel.offsetX + padL + plotW,
              y2: y,
              stroke: 'var(--chart-grid)',
              'stroke-dasharray': '4 4',
            })
          );
          g.appendChild(
            el(
              'text',
              {
                x: panel.offsetX + padL - 8,
                y: y + 4,
                'text-anchor': 'end',
                fill: 'var(--chart-text)',
                'font-size': 11,
              },
              formatPow10Label(tick.exp)
            )
          );
        });
      } else {
        linearRange.ticks.forEach((tickVal) => {
          const y = mapY(tickVal);
          g.appendChild(
            el('line', {
              x1: panel.offsetX + padL,
              y1: y,
              x2: panel.offsetX + padL + plotW,
              y2: y,
              stroke: 'var(--chart-grid)',
              'stroke-dasharray': '4 4',
            })
          );
          g.appendChild(
            el(
              'text',
              {
                x: panel.offsetX + padL - 8,
                y: y + 4,
                'text-anchor': 'end',
                fill: 'var(--chart-text)',
                'font-size': 11,
              },
              formatMsCompact(tickVal)
            )
          );
        });
      }

      // Axes
      g.appendChild(
        el('line', {
          x1: panel.offsetX + padL,
          y1: padT,
          x2: panel.offsetX + padL,
          y2: padT + plotH,
          stroke: 'var(--chart-axis)',
          'stroke-width': 1.5,
        })
      );
      g.appendChild(
        el('line', {
          x1: panel.offsetX + padL,
          y1: padT + plotH,
          x2: panel.offsetX + padL + plotW,
          y2: padT + plotH,
          stroke: 'var(--chart-axis)',
          'stroke-width': 1.5,
        })
      );

      // X ticks & labels
      sizes.forEach((sz, idx) => {
        const x = mapX(idx, panel.offsetX);
        g.appendChild(
          el('line', {
            x1: x,
            y1: padT,
            x2: x,
            y2: padT + plotH,
            stroke: 'var(--chart-grid)',
            'stroke-dasharray': '2 4',
          })
        );
        g.appendChild(
          el(
            'text',
            {
              x,
              y: padT + plotH + 20,
              'text-anchor': 'middle',
              fill: 'var(--chart-text)',
              'font-size': 11.5,
              'font-weight': 600,
            },
            `${sz} MB`
          )
        );
      });

      g.appendChild(
        el(
          'text',
          {
            x: panel.offsetX + padL + plotW / 2,
            y: height - 12,
            'text-anchor': 'middle',
            fill: 'var(--chart-text)',
            'font-size': 11.5,
          },
          'Kích thước dữ liệu (MB)'
        )
      );

      // Lines & Markers
      const minLabelY = padT + 10;
      const maxLabelY = padT + plotH - 8;
      const minLabelGap = 13;
      const endpointLabels = [];

      algorithms.forEach((alg) => {
        const style = ALGO_STYLES[alg] || { color: '#94a3b8' };
        const pts = sizes
          .map((sz, idx) => {
            const row = fileBenchmarks.find((r) => r.algorithm === alg && Number(r.size_mb) === sz);
            if (!row) return null;
            const val = Number(row[panel.field]);
            return { x: mapX(idx, panel.offsetX), y: mapY(val), val, sz };
          })
          .filter(Boolean);

        if (pts.length > 1) {
          const d = pts.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ');
          g.appendChild(
            el('path', {
              d,
              fill: 'none',
              stroke: style.color,
              'stroke-width': 2.6,
              'stroke-linecap': 'round',
              'stroke-linejoin': 'round',
            })
          );
        }

        pts.forEach((p, idx) => {
          const dot = el('circle', {
            cx: p.x.toFixed(1),
            cy: p.y.toFixed(1),
            r: 4.5,
            fill: style.color,
            stroke: 'var(--chart-bg)',
            'stroke-width': 1.5,
          });
          dot.appendChild(
            el('title', {}, `${alg} (${p.sz} MB): ${formatMsCompact(p.val)} ms`)
          );
          g.appendChild(dot);

          // Collect rightmost point labels so we can clamp inside plot area and stagger overlaps
          if (idx === pts.length - 1) {
            endpointLabels.push({
              x: p.x - 6,
              rawY: p.y,
              y: Math.max(minLabelY, Math.min(maxLabelY, p.y - 6)),
              color: style.color,
              text: `${formatMsCompact(p.val)} ms`,
            });
          }
        });
      });

      // Resolve vertical collisions so small-value labels (e.g. AES-128/256-GCM) never hit X-axis or each other
      endpointLabels.sort((a, b) => a.rawY - b.rawY);
      if (endpointLabels.length > 0) {
        const lastIdx = endpointLabels.length - 1;
        endpointLabels[lastIdx].y = Math.max(
          minLabelY,
          Math.min(maxLabelY, endpointLabels[lastIdx].y)
        );
        for (let i = lastIdx - 1; i >= 0; i -= 1) {
          const upperBound = endpointLabels[i + 1].y - minLabelGap;
          endpointLabels[i].y = Math.max(
            minLabelY,
            Math.min(endpointLabels[i].y, upperBound)
          );
        }
        endpointLabels[0].y = Math.max(minLabelY, endpointLabels[0].y);
        for (let i = 1; i < endpointLabels.length; i += 1) {
          if (endpointLabels[i].y < endpointLabels[i - 1].y + minLabelGap) {
            endpointLabels[i].y = Math.min(maxLabelY, endpointLabels[i - 1].y + minLabelGap);
          }
        }
      }

      endpointLabels.forEach((lbl) => {
        g.appendChild(
          el(
            'text',
            {
              x: lbl.x.toFixed(1),
              y: lbl.y.toFixed(1),
              'text-anchor': 'end',
              fill: lbl.color,
              'font-size': 10.5,
              'font-weight': 700,
            },
            lbl.text
          )
        );
      });

      svg.appendChild(g);
    });

    container.appendChild(svg);
  }

  /**
   * Biểu đồ 2: So sánh cột đôi thang đo Log10 giữa AES-256-GCM và RSA-2048-OAEP (190B)
   * kèm nhãn số ms chính xác ngay trên đỉnh mỗi cột.
   */
  function renderHybrid190bChart(container, hybridRows) {
    clearContainer(container);
    if (!Array.isArray(hybridRows) || hybridRows.length === 0) {
      return;
    }

    const width = 920;
    const height = 370;
    const padL = 82;
    const padR = 36;
    const padT = 56;
    const padB = 62;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;

    const allVals = hybridRows.flatMap((r) => [
      Math.max(Number(r.encrypt_ms), 1e-6),
      Math.max(Number(r.decrypt_ms), 1e-6),
    ]);
    const logRange = buildLogRange(allVals);

    function mapY(val) {
      const clamped = Math.max(val, 10 ** logRange.minExp);
      const exp = Math.log10(clamped);
      const ratio = (exp - logRange.minExp) / (logRange.maxExp - logRange.minExp);
      return padT + plotH * (1 - ratio);
    }

    const svg = el('svg', {
      viewBox: `0 0 ${width} ${height}`,
      role: 'img',
      'aria-label': 'Biểu đồ cột đôi thang Log10 so sánh AES-256-GCM và RSA-2048-OAEP trên 190 byte',
    });

    svg.appendChild(
      el('rect', {
        x: 0,
        y: 0,
        width,
        height,
        rx: 10,
        fill: 'var(--chart-bg)',
        stroke: 'var(--border)',
      })
    );

    // Legend
    const legendItems = [
      { label: 'Mã hóa (Encrypt ms)', color: '#38bdf8' },
      { label: 'Giải mã (Decrypt ms)', color: '#f97316' },
    ];
    legendItems.forEach((item, i) => {
      const lx = width / 2 - 165 + i * 190;
      svg.appendChild(el('rect', { x: lx, y: 18, width: 14, height: 14, rx: 3, fill: item.color }));
      svg.appendChild(
        el(
          'text',
          {
            x: lx + 20,
            y: 30,
            fill: 'var(--chart-title)',
            'font-size': 12.5,
            'font-weight': 700,
          },
          item.label
        )
      );
    });

    // Gridlines (powers of 10)
    logRange.ticks.forEach((tick) => {
      const y = mapY(tick.val);
      svg.appendChild(
        el('line', {
          x1: padL,
          y1: y,
          x2: padL + plotW,
          y2: y,
          stroke: 'var(--chart-grid)',
          'stroke-dasharray': '4 4',
        })
      );
      svg.appendChild(
        el(
          'text',
          {
            x: padL - 10,
            y: y + 4,
            'text-anchor': 'end',
            fill: 'var(--chart-text)',
            'font-size': 11.5,
          },
          `${formatPow10Label(tick.exp)} ms`
        )
      );
    });

    // Axes
    svg.appendChild(
      el('line', {
        x1: padL,
        y1: padT,
        x2: padL,
        y2: padT + plotH,
        stroke: 'var(--chart-axis)',
        'stroke-width': 1.5,
      })
    );
    svg.appendChild(
      el('line', {
        x1: padL,
        y1: padT + plotH,
        x2: padL + plotW,
        y2: padT + plotH,
        stroke: 'var(--chart-axis)',
        'stroke-width': 1.5,
      })
    );

    const baseY = padT + plotH;
    const groupW = plotW / hybridRows.length;
    const barW = Math.min(92, groupW * 0.28);
    const barGap = 16;

    hybridRows.forEach((row, idx) => {
      const centerX = padL + groupW * (idx + 0.5);
      const encVal = Math.max(Number(row.encrypt_ms), 1e-6);
      const decVal = Math.max(Number(row.decrypt_ms), 1e-6);

      const bars = [
        { x: centerX - barW - barGap / 2, val: encVal, raw: Number(row.encrypt_ms), color: '#38bdf8', label: 'Mã hóa' },
        { x: centerX + barGap / 2, val: decVal, raw: Number(row.decrypt_ms), color: '#f97316', label: 'Giải mã' },
      ];

      bars.forEach((bar) => {
        const topY = mapY(bar.val);
        const h = Math.max(4, baseY - topY);
        const rect = el('rect', {
          x: bar.x.toFixed(1),
          y: topY.toFixed(1),
          width: barW.toFixed(1),
          height: h.toFixed(1),
          rx: 5,
          fill: bar.color,
        });
        rect.appendChild(
          el('title', {}, `${row.algorithm} — ${bar.label}: ${formatMsPrecise(bar.raw)}`)
        );
        svg.appendChild(rect);

        // Exact ms value label above every bar
        svg.appendChild(
          el(
            'text',
            {
              x: (bar.x + barW / 2).toFixed(1),
              y: (topY - 8).toFixed(1),
              'text-anchor': 'middle',
              fill: 'var(--chart-title)',
              'font-size': 12,
              'font-weight': 700,
            },
            formatMsPrecise(bar.raw)
          )
        );
      });

      // Algorithm label on X axis
      svg.appendChild(
        el(
          'text',
          {
            x: centerX.toFixed(1),
            y: baseY + 26,
            'text-anchor': 'middle',
            fill: 'var(--chart-title)',
            'font-size': 13.5,
            'font-weight': 700,
          },
          row.algorithm
        )
      );
    });

    svg.appendChild(
      el(
        'text',
        {
          x: padL + plotW / 2,
          y: height - 10,
          'text-anchor': 'middle',
          fill: 'var(--chart-text)',
          'font-size': 11.5,
        },
        'Thang đo Log10 — Thời gian xử lý trung bình trên cùng khối 190 byte (thấp hơn là nhanh hơn)'
      )
    );

    container.appendChild(svg);
  }

  globalScope.VaultCharts = Object.freeze({
    renderSymmetricSpeedChart,
    renderHybrid190bChart,
  });
})(window);
