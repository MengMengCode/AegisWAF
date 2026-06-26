import { useState, useEffect, useRef } from 'react';
import { 
  Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, 
  BarChart, Bar, AreaChart, Area, Legend, PieChart, Pie, Cell
} from 'recharts';
import api from '../api';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import Loading from '../components/Loading';
import { getCountryFlag, getCountryName } from '../lib/countryFlag';
import { getAttackTypeLabel } from '../lib/attackType';

interface DashboardStats {
  total_sites: number;
  active_sites: number;
  blocked_today: number;
  high_risk_today: number;
}

interface TrendData {
  date: string;
  total: number;
  blocked: number;
}

interface TrafficTrendData {
  date: string;
  bytes: number;
  bytes_in: number;
  bytes_out: number;
}

interface MLLatencyTrendData {
  hour: string;
  avg_latency_ms: number;
  max_latency_ms: number;
  min_latency_ms: number;
  request_count: number;
  challenge_count: number;
  allow_count: number;
}

interface AttackTypeData {
  attack_type: string;
  count: number;
}

interface CountryStat {
  country: string;
  requests: number;
  attacks: number;
}

// 企业级配色方案
const CHART_COLORS = {
  primary: '#3b82f6',
  secondary: '#8b5cf6', 
  success: '#10b981',
  warning: '#f59e0b',
  danger: '#ef4444',
  info: '#06b6d4',
  gray: '#6b7280',
};

const PIE_COLORS = ['#3b82f6', '#8b5cf6', '#10b981', '#f59e0b', '#ef4444', '#06b6d4', '#ec4899', '#84cc16'];

export default function Dashboard() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [trends, setTrends] = useState<TrendData[]>([]);
  const [attackTypes, setAttackTypes] = useState<AttackTypeData[]>([]);
  const [countryStats, setCountryStats] = useState<CountryStat[]>([]);
  const [trafficTrends, setTrafficTrends] = useState<TrafficTrendData[]>([]);
  const [mlLatencyTrends, setMLLatencyTrends] = useState<MLLatencyTrendData[]>([]);
  const [mlOverallAvg, setMLOverallAvg] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(true);

  const [mapMetric, setMapMetric] = useState<'requests' | 'attacks'>('requests');
  const [countryRange, setCountryRange] = useState<string>('1d');
  const [trendRange, setTrendRange] = useState<string>('7d');
  const [typeRange, setTypeRange] = useState<string>('7d');
  const [trafficRange, setTrafficRange] = useState<string>('1h');

  const didInitRef = useRef(false);

  useEffect(() => {
    (async () => {
      try {
        const [statsRes, trendsRes, typesRes, countryRes] = await Promise.all([
          api.get<any, DashboardStats>('/stats/dashboard'),
          api.get<any, TrendData[]>(`/stats/trends?range=${encodeURIComponent(trendRange)}`),
          api.get<any, AttackTypeData[]>(`/stats/attack-types?range=${encodeURIComponent(typeRange)}`),
          api.get<any, CountryStat[]>(`/stats/country?range=${encodeURIComponent(countryRange)}`),
        ]);
        setStats(statsRes);
        setTrends(Array.isArray(trendsRes) ? trendsRes : []);
        setAttackTypes(Array.isArray(typesRes) ? typesRes : []);
        setCountryStats(Array.isArray(countryRes) ? countryRes : []);

        try {
          const trafficRes = await api.get<any, TrafficTrendData[]>(`/stats/traffic-trends?range=${encodeURIComponent(trafficRange)}`);
          setTrafficTrends(Array.isArray(trafficRes) ? trafficRes : []);
        } catch {
          setTrafficTrends([]);
        }

        try {
          const mlRes = await api.get<any, { hourly: MLLatencyTrendData[]; overall_avg_ms: number }>('/ai/ml-waf/logs/latency-trends');
          setMLLatencyTrends(Array.isArray(mlRes?.hourly) ? mlRes.hourly : []);
          setMLOverallAvg(mlRes?.overall_avg_ms || 0);
        } catch {
          setMLLatencyTrends([]);
          setMLOverallAvg(0);
        }
      } catch (error) {
        console.error('加载数据失败:', error);
      } finally {
        didInitRef.current = true;
        setLoading(false);
      }
    })();
  }, []);

  const fetchCountryStats = async (range: string) => {
    try {
      const res = await api.get<any, CountryStat[]>(`/stats/country?range=${encodeURIComponent(range)}`);
      setCountryStats(Array.isArray(res) ? res : []);
    } catch (error) {
      console.error('加载国家分布失败:', error);
    }
  };

  useEffect(() => {
    if (!didInitRef.current) return;
    fetchCountryStats(countryRange);
  }, [countryRange]);

  // 10秒自动刷新
  useEffect(() => {
    const id = window.setInterval(async () => {
      try {
        const [statsRes, trendsRes, typesRes, countryRes, trafficRes, mlRes] = await Promise.all([
          api.get<any, DashboardStats>('/stats/dashboard'),
          api.get<any, TrendData[]>(`/stats/trends?range=${encodeURIComponent(trendRange)}`),
          api.get<any, AttackTypeData[]>(`/stats/attack-types?range=${encodeURIComponent(typeRange)}`),
          api.get<any, CountryStat[]>(`/stats/country?range=${encodeURIComponent(countryRange)}`),
          api.get<any, TrafficTrendData[]>(`/stats/traffic-trends?range=${encodeURIComponent(trafficRange)}`),
          api.get<any, { hourly: MLLatencyTrendData[]; overall_avg_ms: number }>('/ai/ml-waf/logs/latency-trends'),
        ]);
        setStats(statsRes);
        setTrends(Array.isArray(trendsRes) ? trendsRes : []);
        setAttackTypes(Array.isArray(typesRes) ? typesRes : []);
        setCountryStats(Array.isArray(countryRes) ? countryRes : []);
        setTrafficTrends(Array.isArray(trafficRes) ? trafficRes : []);
        setMLLatencyTrends(Array.isArray(mlRes?.hourly) ? mlRes.hourly : []);
        setMLOverallAvg(mlRes?.overall_avg_ms || 0);
      } catch {}
    }, 10_000);
    return () => window.clearInterval(id);
  }, [trendRange, typeRange, countryRange, trafficRange]);

  const rangeOptions = [
    { value: '10m', label: '10分钟' },
    { value: '30m', label: '30分钟' },
    { value: '1h', label: '1小时' },
    { value: '12h', label: '12小时' },
    { value: '1d', label: '1天' },
    { value: '7d', label: '7天' },
    { value: '30d', label: '30天' },
  ];

  const fetchTrends = async (range: string) => {
    try {
      const res = await api.get<any, TrendData[]>(`/stats/trends?range=${encodeURIComponent(range)}`);
      setTrends(Array.isArray(res) ? res : []);
    } catch (error) {
      console.error('加载趋势失败:', error);
    }
  };

  const fetchAttackTypes = async (range: string) => {
    try {
      const res = await api.get<any, AttackTypeData[]>(`/stats/attack-types?range=${encodeURIComponent(range)}`);
      setAttackTypes(Array.isArray(res) ? res : []);
    } catch (error) {
      console.error('加载攻击类型分布失败:', error);
    }
  };

  const fetchTrafficTrends = async (range: string) => {
    try {
      const res = await api.get<any, TrafficTrendData[]>(`/stats/traffic-trends?range=${encodeURIComponent(range)}`);
      setTrafficTrends(Array.isArray(res) ? res : []);
    } catch (error) {
      setTrafficTrends([]);
    }
  };

  const pickTrafficUnit = (maxBytes: number) => {
    const abs = Math.max(0, Number(maxBytes || 0));
    const KB = 1024;
    const MB = KB * 1024;
    const GB = MB * 1024;
    const TB = GB * 1024;
    if (abs >= TB) return { unit: 'TB', divisor: TB };
    if (abs >= GB) return { unit: 'GB', divisor: GB };
    if (abs >= MB) return { unit: 'MB', divisor: MB };
    return { unit: 'KB', divisor: KB };
  };

  const formatTrafficValue = (bytes: number, divisor: number) => {
    const v = Number(bytes || 0) / Math.max(1, Number(divisor || 1));
    if (v >= 100) return v.toFixed(0);
    if (v >= 10) return v.toFixed(1);
    return v.toFixed(2);
  };

  useEffect(() => {
    if (!didInitRef.current) return;
    fetchTrends(trendRange);
  }, [trendRange]);

  useEffect(() => {
    if (!didInitRef.current) return;
    fetchAttackTypes(typeRange);
  }, [typeRange]);

  useEffect(() => {
    if (!didInitRef.current) return;
    fetchTrafficTrends(trafficRange);
  }, [trafficRange]);

  // 时间范围选择器组件
  const RangeSelector = ({ value, onChange }: { value: string; onChange: (v: string) => void }) => (
    <div className="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5">
      {rangeOptions.map((o) => (
        <button
          key={o.value}
          type="button"
          onClick={() => onChange(o.value)}
          className={`px-2.5 py-1 text-xs font-medium rounded-md transition-all ${
            value === o.value
              ? 'bg-white text-gray-900 shadow-sm'
              : 'text-gray-500 hover:text-gray-700'
          }`}
        >
          {o.label}
        </button>
      ))}
    </div>
  );

  // 自定义Tooltip样式
  const CustomTooltip = ({ active, payload, label }: any) => {
    if (!active || !payload?.length) return null;
    return (
      <div className="bg-gray-900 text-white px-3 py-2 rounded-lg shadow-xl text-xs">
        <p className="text-gray-300 mb-1">{label}</p>
        {payload.map((entry: any, index: number) => (
          <p key={index} className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full" style={{ backgroundColor: entry.color }} />
            <span>{entry.name}: {typeof entry.value === 'number' ? entry.value.toLocaleString() : entry.value}</span>
          </p>
        ))}
      </div>
    );
  };

  if (loading) {
    return <Loading />;
  }

  const topCountries = countryStats
    .map((r) => ({
      country: String(r.country || '').trim().toUpperCase(),
      requests: Number(r.requests || 0),
      attacks: Number(r.attacks || 0),
    }))
    .filter((r) => r.country !== '' && r.country !== 'UNKNOWN')
    .filter((r) => (mapMetric === 'requests' ? r.requests : r.attacks) > 0)
    .sort((a, b) => (mapMetric === 'requests' ? b.requests - a.requests : b.attacks - a.attacks))
    .slice(0, 8)
    .map((r) => ({ 
      country: r.country, 
      name: `${getCountryFlag(r.country)} ${getCountryName(r.country)}`,
      value: mapMetric === 'requests' ? r.requests : r.attacks 
    }));

  // 攻击类型饼图数据
  const pieData = attackTypes.slice(0, 6).map((item, index) => ({
    name: getAttackTypeLabel(item.attack_type),
    value: item.count,
    color: PIE_COLORS[index % PIE_COLORS.length],
  }));

  return (
    <div className="space-y-6 animate-fade-in">
      {/* 页面标题 */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-gray-900">安全态势总览</h1>
          <p className="text-gray-500 text-sm mt-0.5">实时监控系统运行状态</p>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 px-3 py-1.5 bg-emerald-50 rounded-full">
            <span className="w-2 h-2 bg-emerald-500 rounded-full animate-pulse" />
            <span className="text-xs font-medium text-emerald-700">系统正常</span>
          </div>
          <div className="text-xs text-gray-400">
            {new Date().toLocaleString('zh-CN', { hour: '2-digit', minute: '2-digit' })} 更新
          </div>
        </div>
      </div>

      {/* 核心指标卡片 */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="站点总数"
          value={stats?.total_sites || 0}
          icon={<GlobeIcon />}
          color="blue"
        />
        <StatCard
          title="活跃站点"
          value={stats?.active_sites || 0}
          icon={<CheckCircleIcon />}
          color="emerald"
          subtitle={stats?.total_sites ? `${((stats.active_sites / stats.total_sites) * 100).toFixed(0)}% 在线` : undefined}
        />
        <StatCard
          title="今日拦截"
          value={stats?.blocked_today || 0}
          icon={<ShieldIcon />}
          color="amber"
        />
        <StatCard
          title="高危攻击"
          value={stats?.high_risk_today || 0}
          icon={<AlertIcon />}
          color="red"
        />
      </div>

      {/* 攻击趋势图 */}
      <Card className="overflow-hidden">
        <CardHeader className="border-b border-gray-100 bg-gray-50/50">
          <div className="flex items-center justify-between">
            <div>
              <CardTitle className="text-base">攻击趋势</CardTitle>
              <p className="text-xs text-gray-500 mt-0.5">攻击检测与拦截统计</p>
            </div>
            <RangeSelector value={trendRange} onChange={setTrendRange} />
          </div>
        </CardHeader>
        <CardContent className="p-4">
          <div className="h-[280px]">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trends} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
                <defs>
                  <linearGradient id="colorTotal" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={CHART_COLORS.primary} stopOpacity={0.15}/>
                    <stop offset="95%" stopColor={CHART_COLORS.primary} stopOpacity={0}/>
                  </linearGradient>
                  <linearGradient id="colorBlocked" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={CHART_COLORS.danger} stopOpacity={0.15}/>
                    <stop offset="95%" stopColor={CHART_COLORS.danger} stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" vertical={false} />
                <XAxis dataKey="date" stroke="#9ca3af" fontSize={11} tickLine={false} axisLine={false} />
                <YAxis stroke="#9ca3af" fontSize={11} tickLine={false} axisLine={false} width={40} />
                <Tooltip content={<CustomTooltip />} />
                <Legend 
                  verticalAlign="top" 
                  height={36}
                  formatter={(value) => <span className="text-xs text-gray-600">{value}</span>}
                />
                <Area type="monotone" dataKey="total" name="总攻击" stroke={CHART_COLORS.primary} strokeWidth={2} fill="url(#colorTotal)" />
                <Area type="monotone" dataKey="blocked" name="已拦截" stroke={CHART_COLORS.danger} strokeWidth={2} fill="url(#colorBlocked)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </CardContent>
      </Card>

      {/* 来访统计 + 攻击类型 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* 来访地区统计 */}
        <Card className="overflow-hidden">
          <CardHeader className="border-b border-gray-100 bg-gray-50/50">
            <div className="flex items-center justify-between">
              <div>
                <CardTitle className="text-base">来访地区</CardTitle>
                <p className="text-xs text-gray-500 mt-0.5">按国家/地区统计</p>
              </div>
              <div className="flex items-center gap-2">
                <div className="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5">
                  <button
                    onClick={() => setMapMetric('requests')}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md transition-all ${
                      mapMetric === 'requests' ? 'bg-white text-gray-900 shadow-sm' : 'text-gray-500'
                    }`}
                  >
                    请求
                  </button>
                  <button
                    onClick={() => setMapMetric('attacks')}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md transition-all ${
                      mapMetric === 'attacks' ? 'bg-white text-gray-900 shadow-sm' : 'text-gray-500'
                    }`}
                  >
                    攻击
                  </button>
                </div>
                <RangeSelector value={countryRange} onChange={setCountryRange} />
              </div>
            </div>
          </CardHeader>
          <CardContent className="p-4">
            <div className="h-[300px]">
              {topCountries.length === 0 ? (
                <div className="flex items-center justify-center h-full text-gray-400 text-sm">暂无数据</div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={topCountries} layout="vertical" margin={{ top: 0, right: 20, left: 0, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" horizontal={false} />
                    <XAxis type="number" stroke="#9ca3af" fontSize={11} tickLine={false} axisLine={false} />
                    <YAxis 
                      type="category" 
                      dataKey="name" 
                      stroke="#9ca3af" 
                      fontSize={11} 
                      tickLine={false} 
                      axisLine={false}
                      width={100}
                    />
                    <Tooltip content={<CustomTooltip />} />
                    <Bar 
                      dataKey="value" 
                      name={mapMetric === 'requests' ? '请求数' : '攻击数'}
                      fill={mapMetric === 'requests' ? CHART_COLORS.primary : CHART_COLORS.danger}
                      radius={[0, 4, 4, 0]}
                      barSize={20}
                    />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
          </CardContent>
        </Card>

        {/* 攻击类型分布 */}
        <Card className="overflow-hidden">
          <CardHeader className="border-b border-gray-100 bg-gray-50/50">
            <div className="flex items-center justify-between">
              <div>
                <CardTitle className="text-base">攻击类型分布</CardTitle>
                <p className="text-xs text-gray-500 mt-0.5">按攻击类型统计</p>
              </div>
              <RangeSelector value={typeRange} onChange={setTypeRange} />
            </div>
          </CardHeader>
          <CardContent className="p-4">
            <div className="h-[300px]">
              {pieData.length === 0 ? (
                <div className="flex items-center justify-center h-full text-gray-400 text-sm">暂无攻击数据</div>
              ) : (
                <div className="flex h-full">
                  <div className="flex-1">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={pieData}
                          cx="50%"
                          cy="50%"
                          innerRadius={60}
                          outerRadius={90}
                          paddingAngle={2}
                          dataKey="value"
                        >
                          {pieData.map((entry, index) => (
                            <Cell key={`cell-${index}`} fill={entry.color} />
                          ))}
                        </Pie>
                        <Tooltip content={<CustomTooltip />} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                  <div className="w-40 flex flex-col justify-center gap-2">
                    {pieData.map((item, index) => (
                      <div key={index} className="flex items-center gap-2 text-xs">
                        <span className="w-3 h-3 rounded-sm flex-shrink-0" style={{ backgroundColor: item.color }} />
                        <span className="text-gray-600 truncate flex-1">{item.name}</span>
                        <span className="text-gray-900 font-medium">{item.value}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* 流量统计 */}
      <Card className="overflow-hidden">
        <CardHeader className="border-b border-gray-100 bg-gray-50/50">
          <div className="flex items-center justify-between">
            <div>
              <CardTitle className="text-base">流量统计</CardTitle>
              <p className="text-xs text-gray-500 mt-0.5">上行/下行流量趋势</p>
            </div>
            <RangeSelector value={trafficRange} onChange={setTrafficRange} />
          </div>
        </CardHeader>
        <CardContent className="p-4">
          <div className="h-[240px]">
            {trafficTrends.length === 0 ? (
              <div className="flex items-center justify-center h-full text-gray-400 text-sm">暂无数据</div>
            ) : (
              (() => {
                const maxBytes = trafficTrends.reduce((m, r) => Math.max(m, Number(r.bytes_in || 0), Number(r.bytes_out || 0)), 0);
                const { unit, divisor } = pickTrafficUnit(maxBytes);
                return (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={trafficTrends} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
                      <defs>
                        <linearGradient id="colorIn" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor={CHART_COLORS.warning} stopOpacity={0.15}/>
                          <stop offset="95%" stopColor={CHART_COLORS.warning} stopOpacity={0}/>
                        </linearGradient>
                        <linearGradient id="colorOut" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor={CHART_COLORS.info} stopOpacity={0.15}/>
                          <stop offset="95%" stopColor={CHART_COLORS.info} stopOpacity={0}/>
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" vertical={false} />
                      <XAxis dataKey="date" stroke="#9ca3af" fontSize={11} tickLine={false} axisLine={false} />
                      <YAxis 
                        stroke="#9ca3af" 
                        fontSize={11} 
                        tickLine={false} 
                        axisLine={false}
                        width={50}
                        tickFormatter={(v) => `${formatTrafficValue(Number(v) * divisor, divisor)}${unit}`}
                      />
                      <Tooltip 
                        content={({ active, payload, label }) => {
                          if (!active || !payload?.length) return null;
                          return (
                            <div className="bg-gray-900 text-white px-3 py-2 rounded-lg shadow-xl text-xs">
                              <p className="text-gray-300 mb-1">{label}</p>
                              {payload.map((entry: any, index: number) => (
                                <p key={index} className="flex items-center gap-2">
                                  <span className="w-2 h-2 rounded-full" style={{ backgroundColor: entry.color }} />
                                  <span>{entry.name}: {formatTrafficValue(Number(entry.value) * divisor, divisor)} {unit}</span>
                                </p>
                              ))}
                            </div>
                          );
                        }}
                      />
                      <Legend 
                        verticalAlign="top" 
                        height={36}
                        formatter={(value) => <span className="text-xs text-gray-600">{value}</span>}
                      />
                      <Area 
                        type="monotone" 
                        dataKey={(row: any) => Number(row?.bytes_in || 0) / divisor}
                        name="上行"
                        stroke={CHART_COLORS.warning}
                        strokeWidth={2}
                        fill="url(#colorIn)"
                      />
                      <Area 
                        type="monotone" 
                        dataKey={(row: any) => Number(row?.bytes_out || 0) / divisor}
                        name="下行"
                        stroke={CHART_COLORS.info}
                        strokeWidth={2}
                        fill="url(#colorOut)"
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                );
              })()
            )}
          </div>
        </CardContent>
      </Card>

      {/* ML研判统计 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* ML延迟 */}
        <Card className="overflow-hidden">
          <CardHeader className="border-b border-gray-100 bg-gray-50/50">
            <div className="flex items-center justify-between">
              <div>
                <CardTitle className="text-base">ML研判延迟</CardTitle>
                <p className="text-xs text-gray-500 mt-0.5">
                  近24小时 · 平均 <span className="text-gray-900 font-medium">{mlOverallAvg.toFixed(1)}ms</span>
                </p>
              </div>
            </div>
          </CardHeader>
          <CardContent className="p-4">
            <div className="h-[200px]">
              {mlLatencyTrends.length === 0 ? (
                <div className="flex items-center justify-center h-full text-gray-400 text-sm">暂无数据</div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={mlLatencyTrends} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
                    <defs>
                      <linearGradient id="colorLatency" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor={CHART_COLORS.secondary} stopOpacity={0.15}/>
                        <stop offset="95%" stopColor={CHART_COLORS.secondary} stopOpacity={0}/>
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" vertical={false} />
                    <XAxis 
                      dataKey="hour" 
                      stroke="#9ca3af" 
                      fontSize={11} 
                      tickLine={false} 
                      axisLine={false}
                      tickFormatter={(v) => `${new Date(v).getHours()}:00`}
                    />
                    <YAxis 
                      stroke="#9ca3af" 
                      fontSize={11} 
                      tickLine={false} 
                      axisLine={false}
                      width={45}
                      tickFormatter={(v) => `${v}ms`}
                    />
                    <Tooltip 
                      content={({ active, payload, label }) => {
                        if (!active || !payload?.length) return null;
                        const date = new Date(label);
                        return (
                          <div className="bg-gray-900 text-white px-3 py-2 rounded-lg shadow-xl text-xs">
                            <p className="text-gray-300 mb-1">{date.toLocaleDateString()} {date.getHours()}:00</p>
                            {payload.map((entry: any, index: number) => (
                              <p key={index} className="flex items-center gap-2">
                                <span className="w-2 h-2 rounded-full" style={{ backgroundColor: entry.color }} />
                                <span>{entry.name}: {Number(entry.value).toFixed(1)}ms</span>
                              </p>
                            ))}
                          </div>
                        );
                      }}
                    />
                    <Area 
                      type="monotone" 
                      dataKey="avg_latency_ms" 
                      name="平均延迟"
                      stroke={CHART_COLORS.secondary}
                      strokeWidth={2}
                      fill="url(#colorLatency)"
                    />
                    <Line 
                      type="monotone" 
                      dataKey="max_latency_ms" 
                      name="最大延迟"
                      stroke={CHART_COLORS.warning}
                      strokeWidth={1}
                      strokeDasharray="4 2"
                      dot={false}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>
          </CardContent>
        </Card>

        {/* ML负载 */}
        <Card className="overflow-hidden">
          <CardHeader className="border-b border-gray-100 bg-gray-50/50">
            <div className="flex items-center justify-between">
              <div>
                <CardTitle className="text-base">ML研判负载</CardTitle>
                <p className="text-xs text-gray-500 mt-0.5">近24小时请求量分布</p>
              </div>
            </div>
          </CardHeader>
          <CardContent className="p-4">
            <div className="h-[200px]">
              {mlLatencyTrends.length === 0 ? (
                <div className="flex items-center justify-center h-full text-gray-400 text-sm">暂无数据</div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={mlLatencyTrends} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
                    <defs>
                      <linearGradient id="colorReq" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor={CHART_COLORS.gray} stopOpacity={0.15}/>
                        <stop offset="95%" stopColor={CHART_COLORS.gray} stopOpacity={0}/>
                      </linearGradient>
                      <linearGradient id="colorChallenge" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor={CHART_COLORS.warning} stopOpacity={0.15}/>
                        <stop offset="95%" stopColor={CHART_COLORS.warning} stopOpacity={0}/>
                      </linearGradient>
                      <linearGradient id="colorAllow" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor={CHART_COLORS.success} stopOpacity={0.15}/>
                        <stop offset="95%" stopColor={CHART_COLORS.success} stopOpacity={0}/>
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" vertical={false} />
                    <XAxis 
                      dataKey="hour" 
                      stroke="#9ca3af" 
                      fontSize={11} 
                      tickLine={false} 
                      axisLine={false}
                      tickFormatter={(v) => `${new Date(v).getHours()}:00`}
                    />
                    <YAxis stroke="#9ca3af" fontSize={11} tickLine={false} axisLine={false} width={40} />
                    <Tooltip 
                      content={({ active, payload, label }) => {
                        if (!active || !payload?.length) return null;
                        const date = new Date(label);
                        return (
                          <div className="bg-gray-900 text-white px-3 py-2 rounded-lg shadow-xl text-xs">
                            <p className="text-gray-300 mb-1">{date.toLocaleDateString()} {date.getHours()}:00</p>
                            {payload.map((entry: any, index: number) => (
                              <p key={index} className="flex items-center gap-2">
                                <span className="w-2 h-2 rounded-full" style={{ backgroundColor: entry.color }} />
                                <span>{entry.name}: {entry.value}</span>
                              </p>
                            ))}
                          </div>
                        );
                      }}
                    />
                    <Legend 
                      verticalAlign="top" 
                      height={36}
                      formatter={(value) => <span className="text-xs text-gray-600">{value}</span>}
                    />
                    <Area type="monotone" dataKey="request_count" name="总请求" stroke={CHART_COLORS.gray} strokeWidth={2} fill="url(#colorReq)" />
                    <Area type="monotone" dataKey="challenge_count" name="挑战" stroke={CHART_COLORS.warning} strokeWidth={2} fill="url(#colorChallenge)" />
                    <Area type="monotone" dataKey="allow_count" name="放行" stroke={CHART_COLORS.success} strokeWidth={2} fill="url(#colorAllow)" />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* POW 挑战统计 */}
      <POWStatsSection />
    </div>
  );
}

// 统计卡片组件
function StatCard({ 
  title, 
  value, 
  icon, 
  color,
  subtitle 
}: { 
  title: string; 
  value: number; 
  icon: React.ReactNode;
  color: 'blue' | 'emerald' | 'amber' | 'red';
  subtitle?: string;
}) {
  const colorClasses = {
    blue: 'bg-blue-50 text-blue-600 border-blue-100',
    emerald: 'bg-emerald-50 text-emerald-600 border-emerald-100',
    amber: 'bg-amber-50 text-amber-600 border-amber-100',
    red: 'bg-red-50 text-red-600 border-red-100',
  };

  return (
    <div className="bg-white rounded-xl border border-gray-100 p-5 hover:shadow-md hover:border-gray-200 transition-all">
      <div className="flex items-start justify-between">
        <div className="flex-1">
          <p className="text-sm text-gray-500 font-medium">{title}</p>
          <p className="text-2xl font-bold text-gray-900 mt-1">{value.toLocaleString()}</p>
          {subtitle && <p className="text-xs text-gray-400 mt-1">{subtitle}</p>}
        </div>
        <div className={`w-10 h-10 rounded-lg flex items-center justify-center border ${colorClasses[color]}`}>
          {icon}
        </div>
      </div>
    </div>
  );
}

// 图标组件
function GlobeIcon() {
  return (
    <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9" />
    </svg>
  );
}

function CheckCircleIcon() {
  return (
    <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
    </svg>
  );
}

function ShieldIcon() {
  return (
    <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
    </svg>
  );
}

function AlertIcon() {
  return (
    <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
    </svg>
  );
}

// POW 统计数据接口
interface POWStatsData {
  total_challenges: number;
  total_passed: number;
  total_failed: number;
  pass_rate: number;
  level_stats: {
    level: string;
    total: number;
    passed: number;
    rate: number;
    avg_time_ms: number;
  }[];
  trends: {
    date: string;
    easy: number;
    medium: number;
    hard: number;
    extreme: number;
    passed: number;
  }[];
}

// POW 等级配色
const POW_LEVEL_COLORS = {
  easy: '#10b981',
  medium: '#f59e0b', 
  hard: '#ef4444',
  extreme: '#7c3aed',
};

const POW_LEVEL_NAMES: Record<string, string> = {
  easy: '简单',
  medium: '中等',
  hard: '困难',
  extreme: '极限',
};

// POW 统计组件 - 整合到一个卡片
function POWStatsSection() {
  const [powStats, setPowStats] = useState<POWStatsData | null>(null);
  const [powRange, setPowRange] = useState('7d');
  const [loading, setLoading] = useState(true);

  const rangeOptions = [
    { value: '1h', label: '1小时' },
    { value: '12h', label: '12小时' },
    { value: '1d', label: '1天' },
    { value: '7d', label: '7天' },
    { value: '30d', label: '30天' },
  ];

  const fetchPOWStats = async (range: string) => {
    try {
      const res = await api.get<any, POWStatsData>(`/stats/pow?range=${encodeURIComponent(range)}`);
      setPowStats(res);
    } catch (error) {
      console.error('加载POW统计失败:', error);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchPOWStats(powRange);
  }, [powRange]);

  useEffect(() => {
    const id = setInterval(() => fetchPOWStats(powRange), 10000);
    return () => clearInterval(id);
  }, [powRange]);

  const RangeSelector = ({ value, onChange }: { value: string; onChange: (v: string) => void }) => (
    <div className="inline-flex rounded-lg border border-gray-200 bg-gray-50 p-0.5">
      {rangeOptions.map((o) => (
        <button
          key={o.value}
          type="button"
          onClick={() => onChange(o.value)}
          className={`px-2.5 py-1 text-xs font-medium rounded-md transition-all ${
            value === o.value ? 'bg-white text-gray-900 shadow-sm' : 'text-gray-500 hover:text-gray-700'
          }`}
        >
          {o.label}
        </button>
      ))}
    </div>
  );

  if (loading || !powStats) {
    return (
      <Card className="overflow-hidden">
        <CardHeader className="border-b border-gray-100 bg-gray-50/50">
          <CardTitle className="text-base">POW 人机验证统计</CardTitle>
        </CardHeader>
        <CardContent className="p-4">
          <div className="h-[200px] flex items-center justify-center text-gray-400">加载中...</div>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="overflow-hidden">
      <CardHeader className="border-b border-gray-100 bg-gray-50/50">
        <div className="flex items-center justify-between">
          <div>
            <CardTitle className="text-base">POW 人机验证统计</CardTitle>
            <p className="text-xs text-gray-500 mt-0.5">挑战下发与通过情况</p>
          </div>
          <RangeSelector value={powRange} onChange={setPowRange} />
        </div>
      </CardHeader>
      <CardContent className="p-4">
        <div className="flex gap-6">
          {/* 左侧：概览统计 */}
          <div className="w-64 flex-shrink-0 space-y-4">
            {/* 通过率环形图 + 数据 */}
            <div className="flex items-center gap-4">
              <div className="relative w-20 h-20 flex-shrink-0">
                <svg className="w-20 h-20 transform -rotate-90">
                  <circle cx="40" cy="40" r="32" stroke="#e5e7eb" strokeWidth="6" fill="none" />
                  <circle 
                    cx="40" cy="40" r="32" 
                    stroke="#10b981" 
                    strokeWidth="6" 
                    fill="none"
                    strokeDasharray={`${(powStats.pass_rate / 100) * 201} 201`}
                    strokeLinecap="round"
                  />
                </svg>
                <div className="absolute inset-0 flex items-center justify-center">
                  <span className="text-sm font-bold text-gray-900">{powStats.pass_rate.toFixed(1)}%</span>
                </div>
              </div>
              <div className="flex-1 space-y-1.5">
                <div className="flex justify-between text-xs">
                  <span className="text-gray-500">总挑战</span>
                  <span className="font-medium text-gray-900">{powStats.total_challenges.toLocaleString()}</span>
                </div>
                <div className="flex justify-between text-xs">
                  <span className="text-gray-500">已通过</span>
                  <span className="font-medium text-emerald-600">{powStats.total_passed.toLocaleString()}</span>
                </div>
                <div className="flex justify-between text-xs">
                  <span className="text-gray-500">未通过</span>
                  <span className="font-medium text-red-600">{powStats.total_failed.toLocaleString()}</span>
                </div>
              </div>
            </div>
            
            {/* 各等级下发数量 + 通过率 */}
            <div className="space-y-2 pt-3 border-t border-gray-100">
              <p className="text-xs text-gray-500 font-medium">等级分布与通过率</p>
              {powStats.level_stats.map(stat => (
                <div key={stat.level} className="flex items-center gap-2">
                  <span 
                    className="w-2 h-2 rounded-full flex-shrink-0" 
                    style={{ backgroundColor: POW_LEVEL_COLORS[stat.level as keyof typeof POW_LEVEL_COLORS] }}
                  />
                  <span className="text-xs text-gray-600 w-8">{POW_LEVEL_NAMES[stat.level]}</span>
                  <div className="flex-1 h-1.5 bg-gray-100 rounded-full overflow-hidden">
                    <div 
                      className="h-full rounded-full transition-all"
                      style={{ 
                        width: `${Math.min(stat.rate, 100)}%`,
                        backgroundColor: POW_LEVEL_COLORS[stat.level as keyof typeof POW_LEVEL_COLORS]
                      }}
                    />
                  </div>
                  <span className="text-xs text-gray-400 w-8 text-right">{stat.total}</span>
                  <span className="text-xs text-gray-500 w-10 text-right">{stat.rate.toFixed(0)}%</span>
                </div>
              ))}
            </div>

            {/* 各等级平均挑战时长 */}
            <div className="space-y-2 pt-3 border-t border-gray-100">
              <p className="text-xs text-gray-500 font-medium">平均挑战时长</p>
              {powStats.level_stats.map(stat => (
                <div key={`time-${stat.level}`} className="flex items-center gap-2">
                  <span 
                    className="w-2 h-2 rounded-full flex-shrink-0" 
                    style={{ backgroundColor: POW_LEVEL_COLORS[stat.level as keyof typeof POW_LEVEL_COLORS] }}
                  />
                  <span className="text-xs text-gray-600 w-8">{POW_LEVEL_NAMES[stat.level]}</span>
                  <div className="flex-1 h-1.5 bg-gray-100 rounded-full overflow-hidden">
                    <div 
                      className="h-full rounded-full transition-all"
                      style={{ 
                        width: `${Math.min((stat.avg_time_ms || 0) / 30000 * 100, 100)}%`,
                        backgroundColor: POW_LEVEL_COLORS[stat.level as keyof typeof POW_LEVEL_COLORS]
                      }}
                    />
                  </div>
                  <span className="text-xs text-gray-500 w-14 text-right font-mono">
                    {stat.avg_time_ms > 0 ? `${(stat.avg_time_ms / 1000).toFixed(1)}s` : '-'}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* 右侧：趋势图 */}
          <div className="flex-1 min-w-0">
            <div className="h-[220px]">
              {powStats.trends.length === 0 || powStats.trends.every(t => t.easy + t.medium + t.hard + t.extreme === 0) ? (
                <div className="flex items-center justify-center h-full text-gray-400 text-sm">暂无数据</div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={powStats.trends} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
                    <defs>
                      <linearGradient id="colorEasy" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor={POW_LEVEL_COLORS.easy} stopOpacity={0.4}/>
                        <stop offset="95%" stopColor={POW_LEVEL_COLORS.easy} stopOpacity={0.05}/>
                      </linearGradient>
                      <linearGradient id="colorMedium" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor={POW_LEVEL_COLORS.medium} stopOpacity={0.4}/>
                        <stop offset="95%" stopColor={POW_LEVEL_COLORS.medium} stopOpacity={0.05}/>
                      </linearGradient>
                      <linearGradient id="colorHard" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor={POW_LEVEL_COLORS.hard} stopOpacity={0.4}/>
                        <stop offset="95%" stopColor={POW_LEVEL_COLORS.hard} stopOpacity={0.05}/>
                      </linearGradient>
                      <linearGradient id="colorExtreme" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor={POW_LEVEL_COLORS.extreme} stopOpacity={0.4}/>
                        <stop offset="95%" stopColor={POW_LEVEL_COLORS.extreme} stopOpacity={0.05}/>
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" vertical={false} />
                    <XAxis dataKey="date" stroke="#9ca3af" fontSize={10} tickLine={false} axisLine={false} />
                    <YAxis stroke="#9ca3af" fontSize={10} tickLine={false} axisLine={false} width={30} />
                    <Tooltip 
                      content={({ active, payload, label }) => {
                        if (!active || !payload?.length) return null;
                        const total = payload.reduce((sum: number, p: any) => sum + (p.value || 0), 0);
                        return (
                          <div className="bg-gray-900 text-white px-3 py-2 rounded-lg shadow-xl text-xs">
                            <p className="text-gray-300 mb-1">{label} · 共 {total} 次</p>
                            {payload.filter((p: any) => p.value > 0).map((entry: any, index: number) => (
                              <p key={index} className="flex items-center gap-2">
                                <span className="w-2 h-2 rounded-full" style={{ backgroundColor: entry.color }} />
                                <span>{entry.name}: {entry.value}</span>
                              </p>
                            ))}
                          </div>
                        );
                      }}
                    />
                    <Legend 
                      verticalAlign="top" 
                      height={30}
                      formatter={(value) => <span className="text-xs text-gray-500">{value}</span>}
                    />
                    <Area type="monotone" dataKey="easy" name="简单" stackId="1" stroke={POW_LEVEL_COLORS.easy} strokeWidth={1.5} fill="url(#colorEasy)" />
                    <Area type="monotone" dataKey="medium" name="中等" stackId="1" stroke={POW_LEVEL_COLORS.medium} strokeWidth={1.5} fill="url(#colorMedium)" />
                    <Area type="monotone" dataKey="hard" name="困难" stackId="1" stroke={POW_LEVEL_COLORS.hard} strokeWidth={1.5} fill="url(#colorHard)" />
                    <Area type="monotone" dataKey="extreme" name="极限" stackId="1" stroke={POW_LEVEL_COLORS.extreme} strokeWidth={1.5} fill="url(#colorExtreme)" />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
