import { useState, useEffect } from 'react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { useToast } from '../components/ui/toast';
import { MLWAFConfig as ConfigType, TrainingChart } from './mlwaf-types';

interface Props {
  config: ConfigType;
  setConfig: (config: ConfigType) => void;
}

export default function MLWAFConfig({ config, setConfig }: Props) {
  const toast = useToast();
  const [savingBasic, setSavingBasic] = useState(false);
  const [savingPow, setSavingPow] = useState(false);
  const [trainingCharts, setTrainingCharts] = useState<TrainingChart[]>([]);
  const [chartsLoading, setChartsLoading] = useState(false);
  const [selectedChart, setSelectedChart] = useState<string | null>(null);
  const [chartImageUrl, setChartImageUrl] = useState<string | null>(null);
  const [chartImageLoading, setChartImageLoading] = useState(false);
  const [chartError, setChartError] = useState<string | null>(null);
  const [chartModalOpen, setChartModalOpen] = useState(false);

  // POW 预览
  const [powPreviewOpen, setPowPreviewOpen] = useState(false);
  const [powPreview, setPowPreview] = useState<{ name: string; range: string; seconds: string; zeros: number } | null>(null);
  const [powChallenge, setPowChallenge] = useState('');
  const [powTestRunning, setPowTestRunning] = useState(false);
  const [powTestResult, setPowTestResult] = useState<{ nonce: number; hash: string; elapsedMs: number } | null>(null);

  // 组件挂载时加载训练图表
  useEffect(() => {
    loadTrainingCharts();
  }, []);

  const saveBasicConfig = async () => {
    setSavingBasic(true);
    try {
      await api.put('/ai/ml-waf/db-config', config);
      toast.success('保存成功');
    } catch (e: unknown) {
      const err = e as { response?: { data?: { error?: string } }; message?: string };
      toast.error('保存失败: ' + (err.response?.data?.error || err.message));
    } finally {
      setSavingBasic(false);
    }
  };

  const savePowConfig = async () => {
    setSavingPow(true);
    try {
      await api.put('/ai/ml-waf/db-config', config);
      toast.success('保存成功');
    } catch (e: unknown) {
      const err = e as { response?: { data?: { error?: string } }; message?: string };
      toast.error('保存失败: ' + (err.response?.data?.error || err.message));
    } finally {
      setSavingPow(false);
    }
  };

  const loadTrainingCharts = async () => {
    setChartsLoading(true);
    try {
      const res = await api.get('/ai/ml-waf/train/charts');
      const data = res.data || res;
      const charts = data.charts || [];
      setTrainingCharts(charts);
      const firstAvailable = charts.find((c: TrainingChart) => c.available);
      if (firstAvailable) {
        setSelectedChart(firstAvailable.name);
        loadChartImage(firstAvailable.name);
      }
    } catch { /* ignore */ } finally {
      setChartsLoading(false);
    }
  };

  const loadChartImage = async (chartName: string) => {
    setChartImageLoading(true);
    setChartImageUrl(null);
    setChartError(null);
    try {
      const token = localStorage.getItem('token');
      if (!token) { setChartError('未登录，请刷新页面重新登录'); return; }
      const response = await fetch(`/admin/api/ai/ml-waf/train/charts/${chartName}`, {
        headers: { 'Authorization': `Bearer ${token}`, 'Accept': 'image/png' }
      });
      if (!response.ok) {
        if (response.status === 401) setChartError('认证已过期，请刷新页面重新登录');
        else if (response.status === 404) setChartError('图表尚未生成，请先训练模型');
        else setChartError(`加载失败 (${response.status})`);
        return;
      }
      const contentType = response.headers.get('content-type');
      if (!contentType || !contentType.includes('image')) { setChartError('返回数据格式错误'); return; }
      const blob = await response.blob();
      setChartImageUrl(URL.createObjectURL(blob));
    } catch { setChartError('网络错误，请稍后重试'); } finally {
      setChartImageLoading(false);
    }
  };

  // POW 测试相关
  const generatePowChallenge = () => {
    const arr = new Uint8Array(16);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(arr);
      return Array.from(arr).map((b) => b.toString(16).padStart(2, '0')).join('');
    }
    let out = '';
    for (let i = 0; i < arr.length; i++) {
      out += Math.floor(Math.random() * 256).toString(16).padStart(2, '0');
    }
    return out;
  };

  const sha256Hex = async (text: string) => {
    if (window.crypto && window.crypto.subtle && window.crypto.subtle.digest) {
      const data = new TextEncoder().encode(text);
      const digest = await window.crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
    }
    // Fallback SHA-256 implementation omitted for brevity
    return '';
  };

  const runPowTest = async () => {
    if (!powPreview || powTestRunning) return;
    setPowTestRunning(true);
    setPowTestResult(null);
    const challenge = generatePowChallenge();
    setPowChallenge(challenge);
    const target = '0'.repeat(powPreview.zeros);
    const start = performance.now();
    let nonce = 0;
    let hash = '';
    while (true) {
      hash = await sha256Hex(`${challenge}:${nonce}`);
      if (target === '' || hash.startsWith(target)) break;
      nonce++;
      if (nonce % 200 === 0) await new Promise((r) => setTimeout(r, 0));
    }
    setPowTestResult({ nonce, hash, elapsedMs: performance.now() - start });
    setPowTestRunning(false);
  };

  return (
    <div className="space-y-6">
      {/* 基础设置 + 模型权重 */}
      <div className="bg-white border rounded-lg">
        <div className="px-4 py-3 border-b bg-gray-50 flex items-center justify-between">
          <h3 className="font-medium text-sm">基础设置</h3>
          <Button size="sm" onClick={saveBasicConfig} disabled={savingBasic}>
            {savingBasic ? '保存中...' : '保存'}
          </Button>
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x">
          {/* 左侧：基础配置 */}
          <div className="divide-y">
            <div className="px-4 py-2.5 flex items-center justify-between">
              <div>
                <div className="text-sm font-medium">启用 ML-WAF</div>
                <div className="text-xs text-gray-500">开启后对流量进行机器学习评分</div>
              </div>
              <button
                onClick={() => setConfig({ ...config, enabled: !config.enabled })}
                className={`relative inline-flex h-5 w-9 items-center rounded-full ${config.enabled ? 'bg-blue-600' : 'bg-gray-300'}`}
              >
                <span className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${config.enabled ? 'translate-x-4' : 'translate-x-0.5'}`} />
              </button>
            </div>
            <div className="px-4 py-2.5 flex items-center justify-between">
              <div>
                <div className="text-sm font-medium">自动训练</div>
                <div className="text-xs text-gray-500">定时自动更新模型</div>
              </div>
              <button
                onClick={() => setConfig({ ...config, auto_train_enabled: !config.auto_train_enabled })}
                className={`relative inline-flex h-5 w-9 items-center rounded-full ${config.auto_train_enabled ? 'bg-blue-600' : 'bg-gray-300'}`}
              >
                <span className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${config.auto_train_enabled ? 'translate-x-4' : 'translate-x-0.5'}`} />
              </button>
            </div>
            <div className="px-4 py-2.5 flex items-center justify-between">
              <span className="text-sm">训练间隔</span>
              <div className="flex items-center gap-2">
                <Input type="number" value={config.train_interval_hours}
                  onChange={(e) => setConfig({ ...config, train_interval_hours: parseInt(e.target.value) || 24 })}
                  className="h-7 w-16 text-sm" />
                <span className="text-xs text-gray-500">小时</span>
              </div>
            </div>
            <div className="px-4 py-2.5 flex items-center justify-between">
              <span className="text-sm">AI 审判阈值</span>
              <div className="flex items-center gap-2">
                <input type="range" min="0" max="100" value={config.ai_review_threshold}
                  onChange={(e) => setConfig({ ...config, ai_review_threshold: parseFloat(e.target.value) })}
                  className="w-48 h-1.5 accent-blue-600" />
                <span className="text-sm font-mono w-8">{config.ai_review_threshold}</span>
              </div>
            </div>
            <div className="px-4 py-2.5 flex items-center justify-between">
              <span className="text-sm">POW 白名单时间</span>
              <div className="flex items-center gap-2">
                <Input type="number" value={config.pow_whitelist_minutes}
                  onChange={(e) => setConfig({ ...config, pow_whitelist_minutes: parseInt(e.target.value) || 30 })}
                  className="h-7 w-16 text-sm" />
                <span className="text-xs text-gray-500">分钟</span>
              </div>
            </div>
            <div className="px-4 py-2.5 flex items-center justify-between">
              <div>
                <span className="text-sm">信任记录保留</span>
                <p className="text-xs text-gray-400">0=永久保留</p>
              </div>
              <div className="flex items-center gap-2">
                <Input type="number" value={config.trust_retention_days ?? 30}
                  onChange={(e) => setConfig({ ...config, trust_retention_days: parseInt(e.target.value) || 0 })}
                  className="h-7 w-16 text-sm" />
                <span className="text-xs text-gray-500">天</span>
              </div>
            </div>
            <div className="px-4 py-2.5 flex items-center justify-between">
              <div>
                <span className="text-sm">检测日志保留</span>
                <p className="text-xs text-gray-400">0=永久保留</p>
              </div>
              <div className="flex items-center gap-2">
                <Input type="number" value={config.log_retention_days ?? 7}
                  onChange={(e) => setConfig({ ...config, log_retention_days: parseInt(e.target.value) || 0 })}
                  className="h-7 w-16 text-sm" />
                <span className="text-xs text-gray-500">天</span>
              </div>
            </div>
            <div className="px-4 py-2.5 flex items-center justify-between">
              <div>
                <span className="text-sm">日志最大条数</span>
                <p className="text-xs text-gray-400">0=不限制</p>
              </div>
              <div className="flex items-center gap-2">
                <Input type="number" value={config.max_log_count ?? 100000}
                  onChange={(e) => setConfig({ ...config, max_log_count: parseInt(e.target.value) || 0 })}
                  className="h-7 w-20 text-sm" />
                <span className="text-xs text-gray-500">条</span>
              </div>
            </div>
          </div>
          {/* 右侧：模型权重 */}
          <div className="p-4">
            <div className="text-xs text-gray-500 uppercase tracking-wide mb-3">模型权重</div>
            <div className="space-y-4">
              <div>
                <div className="flex justify-between text-sm mb-1">
                  <span>梯度提升树 (LGB)</span>
                  <span className="font-mono text-xs">{config.lgb_weight}</span>
                </div>
                <input type="range" min="0" max="1" step="0.05" value={config.lgb_weight}
                  onChange={(e) => setConfig({ ...config, lgb_weight: parseFloat(e.target.value) })}
                  className="w-full h-1.5 accent-blue-600" />
              </div>
              <div>
                <div className="flex justify-between text-sm mb-1">
                  <span>孤立森林 (IF)</span>
                  <span className="font-mono text-xs">{config.if_weight}</span>
                </div>
                <input type="range" min="0" max="1" step="0.05" value={config.if_weight}
                  onChange={(e) => setConfig({ ...config, if_weight: parseFloat(e.target.value) })}
                  className="w-full h-1.5 accent-blue-600" />
              </div>
              <div>
                <div className="flex justify-between text-sm mb-1">
                  <span>逻辑回归 (LR)</span>
                  <span className="font-mono text-xs">{config.lr_weight}</span>
                </div>
                <input type="range" min="0" max="1" step="0.05" value={config.lr_weight}
                  onChange={(e) => setConfig({ ...config, lr_weight: parseFloat(e.target.value) })}
                  className="w-full h-1.5 accent-blue-600" />
              </div>
              <div className="pt-2 border-t text-xs text-gray-500">
                权重总和：<span className={`font-mono ${Math.abs(config.lgb_weight + config.if_weight + config.lr_weight - 1) < 0.01 ? 'text-green-600' : 'text-red-600'}`}>
                  {(config.lgb_weight + config.if_weight + config.lr_weight).toFixed(2)}
                </span>
                {Math.abs(config.lgb_weight + config.if_weight + config.lr_weight - 1) >= 0.01 && <span className="text-red-600 ml-1">（应为 1.0）</span>}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* POW 挑战难度设置 */}
      <div className="bg-white border rounded-lg overflow-hidden">
        <div className="px-5 py-3 border-b flex items-center justify-between">
          <div>
            <h3 className="font-medium text-sm">验证难度分级</h3>
            <p className="text-xs text-gray-500 mt-0.5">根据风险分数自动触发不同难度的人机验证</p>
          </div>
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2">
              <span className="text-xs text-gray-500">智能调整</span>
              <button
                onClick={() => setConfig({ ...config, dynamic_threshold_enabled: !config.dynamic_threshold_enabled })}
                className={`relative inline-flex h-5 w-9 items-center rounded-full transition-colors ${config.dynamic_threshold_enabled ? 'bg-blue-600' : 'bg-gray-300'}`}
              >
                <span className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${config.dynamic_threshold_enabled ? 'translate-x-4' : 'translate-x-0.5'}`} />
              </button>
            </div>
            <Button size="sm" onClick={savePowConfig} disabled={savingPow}>
              {savingPow ? '保存中...' : '保存'}
            </Button>
          </div>
        </div>
        
        {config.dynamic_threshold_enabled && (
          <div className="px-5 py-3 bg-blue-50 border-b text-xs">
            <div className="flex items-center justify-between mb-2">
              <span className="text-blue-700">
                <span className="font-medium">智能模式</span> - 系统根据攻击情况自动调整阈值
              </span>
              <div className="flex items-center gap-3 text-blue-600">
                <span>攻击率: {((config.attack_rate_last_1h || 0) * 100).toFixed(2)}%</span>
                <span>通过率: {((config.challenge_pass_rate || 0) * 100).toFixed(1)}%</span>
                <span className={`${(config.pow_time_anomaly_rate || 0) > 0.1 ? 'text-red-600 font-medium' : ''}`}>
                  异常率: {((config.pow_time_anomaly_rate || 0) * 100).toFixed(1)}%
                </span>
              </div>
            </div>
            <div className="flex items-center gap-4 mb-2 text-blue-600">
              <span className="text-gray-500">POW平均耗时:</span>
              <span className="px-1.5 py-0.5 rounded bg-blue-100">简单 {config.avg_pow_time_easy ? `${(config.avg_pow_time_easy / 1000).toFixed(1)}s` : '-'}</span>
              <span className="px-1.5 py-0.5 rounded bg-amber-100">中等 {config.avg_pow_time_medium ? `${(config.avg_pow_time_medium / 1000).toFixed(1)}s` : '-'}</span>
              <span className="px-1.5 py-0.5 rounded bg-orange-100">困难 {config.avg_pow_time_hard ? `${(config.avg_pow_time_hard / 1000).toFixed(1)}s` : '-'}</span>
              <span className="px-1.5 py-0.5 rounded bg-red-100">极限 {config.avg_pow_time_extreme ? `${(config.avg_pow_time_extreme / 1000).toFixed(1)}s` : '-'}</span>
            </div>
            <div className="flex items-center gap-2 text-blue-600">
              <span className="text-gray-500">当前区间:</span>
              <span className="px-1.5 py-0.5 rounded bg-emerald-100 text-emerald-700">通过 0-{Math.round(config.current_easy_threshold || config.pow_easy_threshold)}</span>
              <span className="px-1.5 py-0.5 rounded bg-blue-100 text-blue-700">简单 {Math.round(config.current_easy_threshold || config.pow_easy_threshold)}-{Math.round(config.current_medium_threshold || config.pow_medium_threshold)}</span>
              <span className="px-1.5 py-0.5 rounded bg-amber-100 text-amber-700">中等 {Math.round(config.current_medium_threshold || config.pow_medium_threshold)}-{Math.round(config.current_hard_threshold || config.pow_hard_threshold)}</span>
              <span className="px-1.5 py-0.5 rounded bg-orange-100 text-orange-700">困难 {Math.round(config.current_hard_threshold || config.pow_hard_threshold)}-{Math.round(config.current_extreme_threshold || config.pow_extreme_threshold)}</span>
              <span className="px-1.5 py-0.5 rounded bg-red-100 text-red-700">极限 {Math.round(config.current_extreme_threshold || config.pow_extreme_threshold)}-100</span>
              {config.last_threshold_adjust_at && (
                <span className="ml-2 text-gray-400">上次调整: {new Date(config.last_threshold_adjust_at).toLocaleString()}</span>
              )}
            </div>
          </div>
        )}

        <div className="p-4">
          {/* 难度级别卡片 */}
          <div className="grid grid-cols-5 gap-2 mb-4">
            {(() => {
              const easyThreshold = config.dynamic_threshold_enabled ? config.current_easy_threshold : config.pow_easy_threshold;
              const mediumThreshold = config.dynamic_threshold_enabled ? config.current_medium_threshold : config.pow_medium_threshold;
              const hardThreshold = config.dynamic_threshold_enabled ? config.current_hard_threshold : config.pow_hard_threshold;
              const extremeThreshold = config.dynamic_threshold_enabled ? config.current_extreme_threshold : config.pow_extreme_threshold;
              
              return [
                { name: '通过', range: [0, easyThreshold], color: 'emerald', desc: '直接放行', time: '-' },
                { name: '简单', range: [easyThreshold, mediumThreshold], color: 'blue', desc: '轻度验证', time: '2-4秒' },
                { name: '中等', range: [mediumThreshold, hardThreshold], color: 'amber', desc: '标准验证', time: '5-10秒' },
                { name: '困难', range: [hardThreshold, extremeThreshold], color: 'orange', desc: '强力验证', time: '10-20秒' },
                { name: '极限', range: [extremeThreshold, 100], color: 'red', desc: '最高难度', time: '20-40秒' },
              ].map((level, i) => (
                <div key={i} className={`relative rounded-lg border p-2 transition-all ${
                  i === 0 ? 'border-emerald-200 bg-emerald-50' :
                  i === 1 ? 'border-blue-200 bg-blue-50' :
                  i === 2 ? 'border-amber-200 bg-amber-50' :
                  i === 3 ? 'border-orange-200 bg-orange-50' :
                  'border-red-200 bg-red-50'
                }`}>
                  <div className={`text-xs font-bold ${
                    i === 0 ? 'text-emerald-700' :
                    i === 1 ? 'text-blue-700' :
                    i === 2 ? 'text-amber-700' :
                    i === 3 ? 'text-orange-700' :
                    'text-red-700'
                  }`}>{level.name}</div>
                  <div className="text-sm font-mono font-bold text-gray-800">{Math.round(level.range[0])}-{Math.round(level.range[1])}</div>
                  <div className="text-[10px] text-gray-500">{level.desc}</div>
                  {level.time !== '-' && <div className="text-[10px] text-gray-400">{level.time}</div>}
                </div>
              ));
            })()}
          </div>

          {/* 拖动调节器 - 仅在手动模式下可用 */}
          {!config.dynamic_threshold_enabled ? (
            <>
              <div className="relative pt-6 pb-2">
                <div 
                  className="relative h-6 rounded-md overflow-visible select-none shadow-inner"
                  style={{ background: 'linear-gradient(to right, #10b981 0%, #3b82f6 20%, #f59e0b 45%, #f97316 70%, #ef4444 100%)' }}
                  onMouseMove={(e) => {
                    if (!(window as any).__powDragging) return;
                    const rect = e.currentTarget.getBoundingClientRect();
                    const x = Math.max(0, Math.min(e.clientX - rect.left, rect.width));
                    const percent = Math.round((x / rect.width) * 100);
                    const dragging = (window as any).__powDragging;
                    if (dragging === 'easy') {
                      const newVal = Math.min(percent, config.pow_medium_threshold - 1);
                      if (newVal >= 0) setConfig({ ...config, pow_easy_threshold: newVal });
                    } else if (dragging === 'medium') {
                      const newVal = Math.max(config.pow_easy_threshold + 1, Math.min(percent, config.pow_hard_threshold - 1));
                      setConfig({ ...config, pow_medium_threshold: newVal });
                    } else if (dragging === 'hard') {
                      const newVal = Math.max(config.pow_medium_threshold + 1, Math.min(percent, config.pow_extreme_threshold - 1));
                      setConfig({ ...config, pow_hard_threshold: newVal });
                    } else if (dragging === 'extreme') {
                      const newVal = Math.max(config.pow_hard_threshold + 1, Math.min(percent, 99));
                      setConfig({ ...config, pow_extreme_threshold: newVal });
                    }
                  }}
                  onMouseUp={() => { (window as any).__powDragging = null; }}
                  onMouseLeave={() => { (window as any).__powDragging = null; }}
                >
                  {[
                    { key: 'easy', value: config.pow_easy_threshold },
                    { key: 'medium', value: config.pow_medium_threshold },
                    { key: 'hard', value: config.pow_hard_threshold },
                    { key: 'extreme', value: config.pow_extreme_threshold },
                  ].map(item => (
                    <div
                      key={item.key}
                      className="absolute top-0 h-full cursor-ew-resize z-10 group"
                      style={{ left: `calc(${item.value}% - 6px)`, width: '12px' }}
                      onMouseDown={(e) => { e.preventDefault(); (window as any).__powDragging = item.key; }}
                    >
                      <div className="absolute -top-5 left-1/2 -translate-x-1/2 bg-gray-800 text-white text-[10px] px-1.5 py-0.5 rounded font-mono font-bold">
                        {item.value}
                      </div>
                      <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-3 h-5 bg-white rounded shadow border border-gray-300 group-hover:border-gray-400 group-hover:scale-110 transition-transform flex items-center justify-center">
                        <div className="w-0.5 h-3 bg-gray-300 rounded"></div>
                      </div>
                    </div>
                  ))}
                </div>
                <div className="flex justify-between text-[10px] text-gray-400 mt-1 px-0.5 font-mono">
                  <span>0</span><span>20</span><span>40</span><span>60</span><span>80</span><span>100</span>
                </div>
              </div>
              <div className="text-[10px] text-gray-400 text-center">拖动手柄调整阈值</div>
            </>
          ) : (
            <div className="text-center py-2">
              <div className="text-xs text-gray-500">系统每5分钟根据攻击情况自动调整阈值，只会向更严格方向调整</div>
            </div>
          )}
        </div>
      </div>

      {/* 训练图表弹窗 */}
      {chartModalOpen && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => setChartModalOpen(false)}>
          <div className="bg-white rounded-lg w-full max-w-4xl max-h-[85vh] overflow-hidden m-4" onClick={(e) => e.stopPropagation()}>
            <div className="sticky top-0 bg-white border-b px-5 py-4 flex items-center justify-between">
              <div>
                <h3 className="font-medium">模型训练可视化</h3>
                <p className="text-sm text-gray-500 mt-0.5">训练完成后自动生成分析图表</p>
              </div>
              <button onClick={() => setChartModalOpen(false)} className="text-gray-400 hover:text-gray-600 text-xl">✕</button>
            </div>
            <div className="p-5 overflow-y-auto max-h-[calc(85vh-80px)]">
              {chartsLoading ? (
                <div className="text-center py-12 text-gray-500 text-sm">加载中...</div>
              ) : trainingCharts.length > 0 ? (
                <div className="space-y-4">
                  <div className="flex flex-wrap gap-2">
                    {trainingCharts.map((chart) => (
                      <button
                        key={chart.name}
                        onClick={() => chart.available && loadChartImage(chart.name)}
                        disabled={!chart.available}
                        className={`px-3 py-2 text-sm rounded-lg border transition-all ${
                          selectedChart === chart.name
                            ? 'bg-blue-50 border-blue-300 text-blue-700'
                            : chart.available
                            ? 'bg-white hover:bg-gray-50 border-gray-200 text-gray-700'
                            : 'bg-gray-100 border-gray-200 text-gray-400 cursor-not-allowed'
                        }`}
                      >
                        {chart.description}
                        {!chart.available && <span className="ml-1 text-xs">(未生成)</span>}
                      </button>
                    ))}
                  </div>
                  {selectedChart ? (
                    <div className="border rounded-lg p-4 bg-gray-50 min-h-[300px] flex items-center justify-center">
                      {chartImageLoading ? (
                        <div className="text-gray-500 text-sm">加载图表中...</div>
                      ) : chartImageUrl ? (
                        <img src={chartImageUrl} alt={selectedChart} className="max-w-full max-h-[500px] mx-auto rounded shadow-sm object-contain" />
                      ) : chartError ? (
                        <div className="text-center">
                          <div className="text-red-500 text-sm mb-2">{chartError}</div>
                          <button onClick={() => loadChartImage(selectedChart)} className="text-blue-600 text-sm hover:underline">重试</button>
                        </div>
                      ) : (
                        <div className="text-gray-500 text-sm">图表加载失败</div>
                      )}
                    </div>
                  ) : (
                    <div className="text-center py-16 text-gray-500 text-sm border rounded-lg bg-gray-50">尚无可用图表，请先训练模型</div>
                  )}
                </div>
              ) : (
                <div className="text-center py-16 text-gray-500 text-sm">暂无可视化图表，请先训练模型后查看</div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* POW 测试弹窗 */}
      {powPreviewOpen && powPreview && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => setPowPreviewOpen(false)}>
          <div className="bg-white rounded-lg w-full max-w-2xl max-h-[80vh] overflow-auto m-4" onClick={(e) => e.stopPropagation()}>
            <div className="sticky top-0 bg-white border-b px-4 py-3 flex items-center justify-between">
              <h3 className="font-medium">POW 难度测试 - {powPreview.name}</h3>
              <button onClick={() => setPowPreviewOpen(false)} className="text-gray-400 hover:text-gray-600">✕</button>
            </div>
            <div className="p-4 space-y-4 text-sm">
              <div className="grid grid-cols-3 gap-3">
                <div className="bg-gray-50 p-3 rounded">
                  <div className="text-xs text-gray-500">区间</div>
                  <div className="font-mono">{powPreview.range}</div>
                </div>
                <div className="bg-gray-50 p-3 rounded">
                  <div className="text-xs text-gray-500">耗时</div>
                  <div className="font-mono">{powPreview.seconds}</div>
                </div>
                <div className="bg-gray-50 p-3 rounded">
                  <div className="text-xs text-gray-500">SHA 前导 0 位数</div>
                  <div className="font-mono">{powPreview.zeros}</div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <Button size="sm" variant="outline" onClick={runPowTest} disabled={powTestRunning}>
                  {powTestRunning ? '测试中...' : '测试挑战'}
                </Button>
              </div>
              {powChallenge && (
                <div className="border rounded-md bg-gray-50 p-3 space-y-2">
                  <div className="text-xs text-gray-500">挑战框</div>
                  <div className="font-mono text-xs break-all">challenge: {powChallenge}</div>
                  <div className="text-xs text-gray-500">要求：SHA-256(challenge:nonce) 前导 0 个数 ≥ {powPreview.zeros}</div>
                </div>
              )}
              {powTestResult && (
                <div className="border rounded-md p-3 space-y-1">
                  <div>耗时: {powTestResult.elapsedMs.toFixed(0)} ms</div>
                  <div>Nonce: <span className="font-mono">{powTestResult.nonce}</span></div>
                  <div>Hash: <span className="font-mono break-all">{powTestResult.hash}</span></div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
