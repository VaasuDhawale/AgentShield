import { useEffect, useRef } from 'react';
import { BarChart, GraphChart, LineChart, PieChart } from 'echarts/charts';
import { AriaComponent, GridComponent, LegendComponent, TooltipComponent, TitleComponent } from 'echarts/components';
import { init, use, type EChartsCoreOption } from 'echarts/core';
import { CanvasRenderer } from 'echarts/renderers';
import 'echarts/theme/v5.js';

use([BarChart, GraphChart, LineChart, PieChart, AriaComponent, GridComponent, LegendComponent, TooltipComponent, TitleComponent, CanvasRenderer]);

export type ChartTheme = { text: string; grid: string; colors: string[] };
export default function Chart({ label, config, graph, onSelect }: { label: string; config: (theme: ChartTheme) => EChartsCoreOption;
  graph?: boolean; onSelect?: (name: string) => void }) {
  const node = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!node.current) return;
    const chart = init(node.current, 'v5');
    const paint = () => {
      const computed = getComputedStyle(document.documentElement);
      const token = (name: string) => computed.getPropertyValue(`--${name}`).trim();
      const color = ['chart-primary', 'chart-secondary', 'medium', 'high', 'critical', 'low'].map(token);
      chart.setOption({ color, textStyle: { color: token('text'), fontFamily: 'Inter Variable' },
        aria: { enabled: true, label: { description: label } }, tooltip: { renderMode: 'richText', confine: true },
        animation: !window.matchMedia('(prefers-reduced-motion: reduce)').matches, animationDuration: 180,
        ...config({ text: token('muted'), grid: token('grid'), colors: color }) });
    };
    paint();
    const observer = new ResizeObserver(() => chart.resize());
    observer.observe(node.current);
    const themes = new MutationObserver(paint);
    themes.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    if (onSelect) chart.on('click', payload => { if (typeof payload.name === 'string') onSelect(payload.name); });
    return () => { observer.disconnect(); themes.disconnect(); chart.dispose(); };
  }, [label, config, onSelect]);
  return <div ref={node} className={`chart${graph ? ' graph' : ''}`} aria-label={label} role="img" />;
}
