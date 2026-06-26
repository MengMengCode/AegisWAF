import { useState, useEffect } from 'react';
import api from '../api';
import { Button } from '../components/ui/button';
import { useToast } from '../components/ui/toast';
import { RefreshCw, ChevronDown, ChevronRight, Image, CheckCircle, XCircle } from 'lucide-react';

interface TrainingHistory {
  id: number;
  created_at: string;
  model_version: string;
  total_samples: number;
  attack_samples: number;
  normal_samples: number;
  high_quality_samples: number;
  lgb_auc: number;
  if_auc: number;
  lr_auc: number;
  final_auc: number;
  source_stats: string;
  status: string;
  message: string;
  duration: number;
  evaluation_done: boolean;
  evaluation_at: string | null;
}

interface ModelEvaluation {
  id: number;
  created_at: string;
  training_history_id: number;
  model_version: string;
  total_samples: number;
  agreement_rate: number;
  ml_attack_ai_attack: number;
  ml_attack_ai_normal: number;
  ml_normal_ai_attack: number;
  ml_normal_ai_normal: number;
  precision: number;
  recall: number;
  f1_score: number;
  results: string;
  status: string;
}

interface TrainingChart {
  name: string;
  available: boolean;
  description: string;
}

export default function MLEvaluation() {
  const toast = useToast();
  const [loading, setLoading] = useState(true);
  const [histories, setHistories] = useState<TrainingHistory[]>([]);
  const [evaluations, setEvaluations] = useState<ModelEvaluation[]>([]);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [chartModalOpen, setChartModalOpen] = useState(false);
  const [selectedVersion, setSelectedVersion] = useState<string | null>(null);
  const [trainingCharts, setTrainingCharts] = useState<TrainingChart[]>([]);
  const [selectedChart, setSelectedChart] = useState<string | null>(null);
  const [chartImageUrl, setChartImageUrl] = useState<string | null>(null);
  const [chartLoading, setChartLoading] = useState(false);
  const [chartError, setChartError] = useState<string | null>(null);

  useEffect(() => { loadData(); }, []);

  const loadData = async () => {
    setLoading(true);
    try {
      const [historyRes, evalRes] = await Promise.all([
        api.get('/ai/ml-waf/training-history?page=1&page_size=50') as any,
        api.get('/ai/ml-waf/evaluations?page=1&page_size=50') as any,
      ]);
      setHistories((historyRes.items ? historyRes : historyRes.data || {}).items || []);
      setEvaluations((evalRes.items ? evalRes : evalRes.data || {}).items || []);
    } catch { toast.error('加载数据失败'); }
    finally { setLoading(false); }
  };

  const loadCharts = async () => {
    try {
      const res = await api.get('/ai/ml-waf/train/charts') as any;
      const charts = (res.charts ? res : res.data || {}).charts || [];
      setTrainingCharts(charts);
      const first = charts.find((c: TrainingChart) => c.available);
      if (first) { setSelectedChart(first.name); loadChartImage(first.name); }
    } catch {}
  };

  const loadChartImage = async (name: string) => {
    setChartLoading(true); setChartImageUrl(null); setChartError(null);
    try {
      const res = await fetch('/admin/api/ai/ml-waf/train/charts/' + name, {
        headers: { Authorization: 'Bearer ' + localStorage.getItem('token'), Accept: 'image/png' }
      });
      if (!res.ok) { setChartError(res.status === 404 ? '图表尚未生成' : '加载失败'); return; }
      setChartImageUrl(URL.createObjectURL(await res.blob()));
    } catch { setChartError('网络错误'); }
    finally { setChartLoading(false); }
  };

  const openChartModal = (v: string) => { setSelectedVersion(v); setChartModalOpen(true); loadCharts(); };
  const fmtDur = (ms: number) => ms < 1000 ? ms + 'ms' : ms < 60000 ? (ms/1000).toFixed(1) + 's' : (ms/60000).toFixed(1) + 'min';
  const fmtDate = (s: string) => { if (!s) return '-'; const d = new Date(s); return d.getFullYear() + '/' + (d.getMonth()+1) + '/' + d.getDate() + ' ' + String(d.getHours()).padStart(2,'0') + ':' + String(d.getMinutes()).padStart(2,'0'); };
  const parseStats = (s: string) => { try { return JSON.parse(s || '{}'); } catch { return {}; } };
  const getEval = (id: number) => evaluations.find(e => e.training_history_id === id);

  if (loading) return <div className="flex items-center justify-center h-64 text-gray-500">加载中...</div>;

  const latest = histories[0];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-gray-900">模型评估</h1>
          <p className="text-gray-500 mt-1 text-sm">查看模型训练历史与性能指标</p>
        </div>
        <Button variant="outline" onClick={loadData}><RefreshCw className="w-4 h-4 mr-1" />刷新</Button>
      </div>

      {latest && (
        <div className="bg-white border border-gray-200 rounded-lg">
          <div className="px-4 py-3 border-b border-gray-200 flex items-center justify-between">
            <div><span className="text-sm font-medium text-gray-900">当前模型</span><span className="ml-2 font-mono text-sm text-gray-500">{latest.model_version}</span></div>
            <Button size="sm" variant="outline" onClick={() => openChartModal(latest.model_version)}><Image className="w-4 h-4 mr-1" />训练图表</Button>
          </div>
          <div className="px-4 py-4 grid grid-cols-2 md:grid-cols-5 gap-4 text-sm">
            <div><div className="text-gray-500">融合 AUC</div><div className="text-xl font-semibold text-gray-900">{(latest.final_auc*100).toFixed(1)}%</div></div>
            <div><div className="text-gray-500">LightGBM AUC</div><div className="text-xl font-semibold text-gray-900">{(latest.lgb_auc*100).toFixed(1)}%</div></div>
            <div><div className="text-gray-500">LR AUC</div><div className="text-xl font-semibold text-gray-900">{(latest.lr_auc*100).toFixed(1)}%</div></div>
            <div><div className="text-gray-500">训练样本</div><div className="text-xl font-semibold text-gray-900">{latest.total_samples}</div><div className="text-xs text-gray-400">{latest.attack_samples} 攻击 / {latest.normal_samples} 正常</div></div>
            <div><div className="text-gray-500">训练耗时</div><div className="text-xl font-semibold text-gray-900">{fmtDur(latest.duration)}</div><div className="text-xs text-gray-400">{fmtDate(latest.created_at)}</div></div>
          </div>
        </div>
      )}

      <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-gray-200 flex items-center justify-between">
          <span className="text-sm font-medium text-gray-900">训练历史</span>
          <span className="text-xs text-gray-500">共 {histories.length} 次训练</span>
        </div>
        <div className="divide-y divide-gray-100">
          {histories.length === 0 ? <div className="px-4 py-12 text-center text-gray-500 text-sm">暂无训练记录</div> : histories.map((h) => {
            const ev = getEval(h.id);
            const expanded = expandedId === h.id;
            const stats = parseStats(h.source_stats);
            return (
              <div key={h.id}>
                <div className="px-4 py-3 flex items-center gap-4 cursor-pointer hover:bg-gray-50" onClick={() => setExpandedId(expanded ? null : h.id)}>
                  {expanded ? <ChevronDown className="w-4 h-4 text-gray-400" /> : <ChevronRight className="w-4 h-4 text-gray-400" />}
                  <div className="flex-1 min-w-0">
                    <span className="font-mono text-sm text-gray-900">{h.model_version}</span>
                    <span className={'ml-2 px-1.5 py-0.5 text-xs rounded ' + (h.status === 'success' ? 'bg-green-100 text-green-700' : 'bg-red-100 text-red-700')}>{h.status === 'success' ? '成功' : '失败'}</span>
                    <span className="ml-3 text-xs text-gray-500">{fmtDate(h.created_at)}</span>
                  </div>
                  <div className="hidden md:flex items-center gap-6 text-sm">
                    <div className="text-center w-16"><div className="font-medium text-gray-900">{(h.final_auc*100).toFixed(1)}%</div><div className="text-xs text-gray-400">AUC</div></div>
                    <div className="text-center w-16"><div className="font-medium text-gray-900">{h.total_samples}</div><div className="text-xs text-gray-400">样本</div></div>
                    <div className="text-center w-16"><div className="font-medium text-gray-900">{fmtDur(h.duration)}</div><div className="text-xs text-gray-400">耗时</div></div>
                  </div>
                  <Button size="sm" variant="ghost" onClick={(e) => { e.stopPropagation(); openChartModal(h.model_version); }}><Image className="w-4 h-4" /></Button>
                </div>
                {expanded && (
                  <div className="px-4 pb-4 pt-2 bg-gray-50 border-t border-gray-100">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div className="bg-white rounded border border-gray-200 p-4">
                        <div className="text-sm font-medium text-gray-900 mb-3">模型性能</div>
                        <table className="w-full text-sm"><tbody>
                          <tr className="border-b border-gray-100"><td className="py-2 text-gray-500">LightGBM AUC</td><td className="py-2 text-right font-mono text-gray-900">{(h.lgb_auc*100).toFixed(2)}%</td></tr>
                          <tr className="border-b border-gray-100"><td className="py-2 text-gray-500">Logistic Regression AUC</td><td className="py-2 text-right font-mono text-gray-900">{(h.lr_auc*100).toFixed(2)}%</td></tr>
                          <tr><td className="py-2 text-gray-500">融合模型 AUC</td><td className="py-2 text-right font-mono text-gray-900">{(h.final_auc*100).toFixed(2)}%</td></tr>
                        </tbody></table>
                      </div>
                      <div className="bg-white rounded border border-gray-200 p-4">
                        <div className="text-sm font-medium text-gray-900 mb-3">训练数据</div>
                        <table className="w-full text-sm"><tbody>
                          <tr className="border-b border-gray-100"><td className="py-2 text-gray-500">总样本</td><td className="py-2 text-right text-gray-900">{h.total_samples}</td></tr>
                          <tr className="border-b border-gray-100"><td className="py-2 text-gray-500">攻击样本</td><td className="py-2 text-right text-red-600">{h.attack_samples} ({((h.attack_samples/h.total_samples)*100).toFixed(1)}%)</td></tr>
                          <tr className="border-b border-gray-100"><td className="py-2 text-gray-500">正常样本</td><td className="py-2 text-right text-green-600">{h.normal_samples} ({((h.normal_samples/h.total_samples)*100).toFixed(1)}%)</td></tr>
                          <tr><td className="py-2 text-gray-500">数据来源</td><td className="py-2 text-right text-gray-600 text-xs">{Object.entries(stats).map(([k,v])=>k+': '+v).join(', ')}</td></tr>
                        </tbody></table>
                      </div>
                    </div>
                    {ev && (
                      <div className="mt-4 bg-white rounded border border-gray-200 p-4">
                        <div className="text-sm font-medium text-gray-900 mb-3">模型验证</div>
                        <div className="grid grid-cols-5 gap-4 text-sm mb-4">
                          <div className="text-center"><div className="text-lg font-semibold text-gray-900">{ev.total_samples}</div><div className="text-xs text-gray-500">验证样本</div></div>
                          <div className="text-center"><div className="text-lg font-semibold text-gray-900">{((ev.ml_attack_ai_attack+ev.ml_normal_ai_normal)/ev.total_samples*100).toFixed(0)}%</div><div className="text-xs text-gray-500">准确率</div></div>
                          <div className="text-center"><div className="text-lg font-semibold text-gray-900">{(ev.precision*100).toFixed(0)}%</div><div className="text-xs text-gray-500">精确率</div></div>
                          <div className="text-center"><div className="text-lg font-semibold text-gray-900">{(ev.recall*100).toFixed(0)}%</div><div className="text-xs text-gray-500">召回率</div></div>
                          <div className="text-center"><div className="text-lg font-semibold text-gray-900">{(ev.f1_score*100).toFixed(0)}%</div><div className="text-xs text-gray-500">F1</div></div>
                        </div>
                        <div className="grid grid-cols-4 gap-2 text-xs mb-4">
                          <div className="bg-gray-50 border border-gray-200 rounded p-2 text-center"><div className="font-semibold text-gray-900">{ev.ml_attack_ai_attack}</div><div className="text-gray-500">TP 正确拦截</div></div>
                          <div className="bg-gray-50 border border-gray-200 rounded p-2 text-center"><div className="font-semibold text-gray-900">{ev.ml_normal_ai_attack}</div><div className="text-gray-500">FP 误报</div></div>
                          <div className="bg-gray-50 border border-gray-200 rounded p-2 text-center"><div className="font-semibold text-gray-900">{ev.ml_attack_ai_normal}</div><div className="text-gray-500">FN 漏报</div></div>
                          <div className="bg-gray-50 border border-gray-200 rounded p-2 text-center"><div className="font-semibold text-gray-900">{ev.ml_normal_ai_normal}</div><div className="text-gray-500">TN 正确放行</div></div>
                        </div>
                        {ev.results && (
                          <div className="max-h-48 overflow-y-auto border border-gray-200 rounded">
                            <table className="w-full text-xs"><thead className="bg-gray-50 sticky top-0"><tr>
                              <th className="px-3 py-2 text-left text-gray-600 font-medium">请求</th>
                              <th className="px-3 py-2 text-center text-gray-600 font-medium w-20">真实</th>
                              <th className="px-3 py-2 text-center text-gray-600 font-medium w-20">ML分数</th>
                              <th className="px-3 py-2 text-center text-gray-600 font-medium w-20">ML判定</th>
                              <th className="px-3 py-2 text-center text-gray-600 font-medium w-16">结果</th>
                            </tr></thead><tbody className="divide-y divide-gray-100">
                              {JSON.parse(ev.results).map((r: any, i: number) => (
                                <tr key={i} className={r.correct === false ? 'bg-red-50' : ''}>
                                  <td className="px-3 py-2 font-mono text-gray-700 truncate max-w-[200px]" title={r.method + ' ' + r.path}>{r.method} {r.path}</td>
                                  <td className="px-3 py-2 text-center"><span className={'px-1.5 py-0.5 rounded text-xs ' + (r.true_label === 'attack' ? 'bg-red-100 text-red-700' : 'bg-green-100 text-green-700')}>{r.true_label === 'attack' ? '攻击' : '正常'}</span></td>
                                  <td className="px-3 py-2 text-center font-mono"><span className={r.ml_score >= 50 ? 'text-red-600' : 'text-gray-600'}>{r.ml_score}</span></td>
                                  <td className="px-3 py-2 text-center"><span className={'px-1.5 py-0.5 rounded text-xs ' + (r.ml_decision === 'attack' ? 'bg-red-100 text-red-700' : 'bg-green-100 text-green-700')}>{r.ml_decision === 'attack' ? '攻击' : '正常'}</span></td>
                                  <td className="px-3 py-2 text-center">{r.correct ? <CheckCircle className="w-4 h-4 text-green-500 mx-auto" /> : <XCircle className="w-4 h-4 text-red-500 mx-auto" />}</td>
                                </tr>
                              ))}
                            </tbody></table>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {chartModalOpen && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => setChartModalOpen(false)}>
          <div className="bg-white rounded-lg w-full max-w-4xl max-h-[85vh] overflow-hidden m-4" onClick={e => e.stopPropagation()}>
            <div className="px-4 py-3 border-b border-gray-200 flex items-center justify-between">
              <div><span className="font-medium text-gray-900">训练图表</span><span className="ml-2 text-sm text-gray-500 font-mono">{selectedVersion}</span></div>
              <button onClick={() => setChartModalOpen(false)} className="text-gray-400 hover:text-gray-600 text-xl">&times;</button>
            </div>
            <div className="p-4 overflow-y-auto max-h-[calc(85vh-60px)]">
              {trainingCharts.length > 0 ? (
                <div className="space-y-4">
                  <div className="flex flex-wrap gap-2">
                    {trainingCharts.map(c => (
                      <button key={c.name} onClick={() => { setSelectedChart(c.name); loadChartImage(c.name); }} disabled={!c.available}
                        className={'px-3 py-1.5 text-sm rounded border ' + (selectedChart === c.name ? 'bg-gray-900 text-white border-gray-900' : c.available ? 'bg-white hover:bg-gray-50 border-gray-300 text-gray-700' : 'bg-gray-100 border-gray-200 text-gray-400 cursor-not-allowed')}>
                        {c.description}
                      </button>
                    ))}
                  </div>
                  <div className="border border-gray-200 rounded bg-gray-50 min-h-[300px] flex items-center justify-center">
                    {chartLoading ? <span className="text-gray-500 text-sm">加载中...</span>
                      : chartImageUrl ? <img src={chartImageUrl} alt={selectedChart || ''} className="max-w-full max-h-[500px] mx-auto" />
                      : chartError ? <div className="text-center"><div className="text-red-500 text-sm mb-2">{chartError}</div><button onClick={() => selectedChart && loadChartImage(selectedChart)} className="text-gray-600 text-sm hover:underline">重试</button></div>
                      : <span className="text-gray-500 text-sm">选择图表查看</span>}
                  </div>
                </div>
              ) : <div className="text-center py-16 text-gray-500 text-sm">暂无图表</div>}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
