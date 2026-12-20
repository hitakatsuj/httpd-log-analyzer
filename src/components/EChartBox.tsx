import React, { useEffect, useRef } from "react";
import * as echarts from "echarts";
import "echarts/theme/v5";

interface EChartBoxProps {
  option: echarts.EChartsCoreOption;
  className?: string;
  style?: React.CSSProperties;
  dark?: boolean;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  onChartClick?: (params: any) => void;
}

export const EChartBox: React.FC<EChartBoxProps> = ({
  option,
  className = "",
  style,
  dark = false,
  onChartClick,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    if (!containerRef.current) return;
    const chart = echarts.init(containerRef.current, dark ? "dark" : "v5", {
      renderer: "canvas",
    });
    chartRef.current = chart;

    const ro = new ResizeObserver(() => {
      chart.resize();
    });
    ro.observe(containerRef.current);

    return () => {
      ro.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
  }, [dark]);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;
    chart.setOption(
      {
        backgroundColor: "transparent",
        ...option,
      },
      { notMerge: true }
    );
  }, [option, dark]);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart || !onChartClick) return;
    chart.off("click");
    chart.on("click", onChartClick);
    return () => {
      chart.off("click", onChartClick);
    };
  }, [onChartClick, dark]);

  return <div ref={containerRef} className={className} style={style} />;
};
