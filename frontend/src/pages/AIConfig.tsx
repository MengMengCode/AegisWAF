import { useEffect, useMemo, useRef, useState } from 'react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import Loading from '../components/Loading';
import { getAttackTypeLabel } from '../lib/attackType';
import { useDialog } from '../components/ui/dialogProvider';
import { useToast } from '../components/ui/toast';

interface AIConfigData {
  enabled: boolean;
  api_endpoint: string;
  api_key: string;
  api_key_set?: boolean;
  model: string;
  max_context_tokens: number;
  security_threshold: number;
  auto_block: boolean;
  auto_add_pattern: boolean;
  preset_prompts: string;
}

interface AIAutoReviewItem {
  id: number;
  created_at: string;
  site_domain: string;
  method: string;
  path: string;
  query: string;
  risk_score: number;
  attack_type: string;
  should_block: boolean;
  reason: string;
  suggest_pattern: string;
  suggest_pattern_type: string;
  suggest_pattern_risk_level: string;
  human_status: string;
  decision: string;
  hit_count: number;
  block_pattern_id?: number;
  block_pattern_enabled?: boolean;
  human_risk_level?: string;
  status?: string;
  ai_error?: string;
  env_risk_score?: number;
  request_risk_score?: number;
  response_risk_score?: number;
  env_reason?: string;
  request_reason?: string;
  response_reason?: string;
  baseline_deviation?: number;
  baseline_note?: string;
  block_condition?: string;
}

type ModalKey = 'api' | 'threshold' | 'prompts' | 'detail' | null;

const getRiskLevel = (score: number | null | undefined) => {
  const s = score ? Math.min(1, Math.max(0, score)) : 0;
  if (s < 0.4) return { label: '低危', color: 'text-green-700', bgColor: 'bg-green-100' };
  if (s < 0.7) return { label: '中危', color: 'text-orange-700', bgColor: 'bg-orange-100' };
  return { label: '高危', color: 'text-red-700', bgColor: 'bg-red-100' };
};

const RiskTag = ({ score }: { score: number | null | undefined }) => {
  const risk = getRiskLevel(score);
  return (
    <span className={`inline-block px-1.5 py-0.5 rounded text-xs font-medium ${risk.bgColor} ${risk.color}`}>
      {risk.label}
    </span>
  );
};

// 研判状态 TAG
const ReviewStatusTag = ({ status }: { status?: string }) => {
  if (!status || status === '') {
    return <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-gray-100 text-gray-600">-</span>;
  }
  switch (status) {
    case 'pending':
      return <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-blue-100 text-blue-700">等待中</span>;
    case 'reviewing':
      return <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-purple-100 text-purple-700">研判中</span>;
    case 'failed':
      return <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-red-100 text-red-700">失败</span>;
    case 'timeout':
      return <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-orange-100 text-orange-700">超时</span>;
    case 'success':
    case 'ai_approved_block':
    case 'ai_approved_whitelist':
      return <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-green-100 text-green-700">已完成</span>;
    default:
      return <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-gray-100 text-gray-600">{status}</span>;
  }
};

const maskKey = (v?: string) => {
  const s = (v || '').trim();
  if (!s) return '-';
  if (s.length <= 8) return '*'.repeat(s.length);
  return `${s.slice(0, 4)}****${s.slice(-4)}`;
};

const clamp01 = (n: number) => Math.min(1, Math.max(0, n));

export default function AIConfig() {
  const dialog = useDialog();
  const toast = useToast();
  const [config, setConfig] = useState<AIConfigData | null>(null);
  const [loading, setLoading] = useState(true);

  const [savingKey, setSavingKey] = useState<ModalKey | 'toggle'>(null);
  const [modal, setModal] = useState<ModalKey>(null);
  const [detailItem, setDetailItem] = useState<AIAutoReviewItem | null>(null);

  const [draftApi, setDraftApi] = useState<{ api_endpoint: string; api_key: string; model: string }>({
    api_endpoint: '', api_key: '', model: 'gpt-3.5-turbo',
  });
  const [modelOptions, setModelOptions] = useState<string[]>([]);
  const [modelLoading, setModelLoading] = useState<boolean>(false);
  const lastModelFetchKeyRef = useRef<string>('');
  const [draftThreshold, setDraftThreshold] = useState<number>(0.7);
  const [draftPrompts, setDraftPrompts] = useState<string>('');

  const [queue, setQueue] = useState<AIAutoReviewItem[]>([]);
  const [queueTotal, setQueueTotal] = useState<number>(0);
  const [queuePage, setQueuePage] = useState<number>(1);
  const [queuePageSize, setQueuePageSize] = useState<number>(15);
  const [queueLoading, setQueueLoading] = useState<boolean>(false);
  const [queueHumanStatus, setQueueHumanStatus] = useState<string>('');
  const [queueDecision, setQueueDecision] = useState<string>('');
  const [queueActionLoading, setQueueActionLoading] = useState<Record<number, string | null>>({});

  const [hitsItemId, setHitsItemId] = useState<number | null>(null);
  const [hitsList, setHitsList] = useState<any[]>([]);
  const [hitsTotal, setHitsTotal] = useState<number>(0);
  const [hitsPage, setHitsPage] = useState<number>(1);
  const [hitsPageSize] = useState<number>(15);
  const [hitsLoading, setHitsLoading] = useState<boolean>(false);
  const [hitsPatternName, setHitsPatternName] = useState<string>('');
  const [trafficLogDetail, setTrafficLogDetail] = useState<any | null>(null);

  const apiSummary = useMemo(() => {
    if (!config) return '-';
    const ep = (config.api_endpoint || '').trim() || '-';
    const model = (config.model || '').trim() || '-';
    return `${ep} / ${model} / ${maskKey(config.api_key)}`;
  }, [config]);

  const thresholdSummary = useMemo(() => {
    const v = clamp01(Number(config?.security_threshold ?? 0.7));
    return v.toFixed(1);
  }, [config]);

  const promptsSummary = useMemo(() => {
    const s = (config?.preset_prompts || '').trim();
    if (!s) return '-';
    const oneLine = s.replace(/\s+/g, ' ');
    return oneLine.length > 80 ? `${oneLine.slice(0, 80)}...` : oneLine;
  }, [config]);

  useEffect(() => { loadConfig(); }, []);
  useEffect(() => { loadQueue(); }, [queuePage, queuePageSize, queueHumanStatus, queueDecision]);

  // 10秒自动刷新
  useEffect(() => {
    const id = window.setInterval(() => {
      loadQueue(true);
    }, 10_000);
    return () => window.clearInterval(id);
  }, [queuePage, queuePageSize, queueHumanStatus, queueDecision]);

  const loadConfig = async () => {
    try {
      const response = await api.get<any, AIConfigData>('/ai/config');
      setConfig(response);
    } catch (error) {
      console.error('加载配置失败:', error);
    } finally {
      setLoading(false);
    }
  };

  const loadQueue = async (silent = false) => {
    if (!silent) setQueueLoading(true);
    try {
      const res = await api.get<any, { data: AIAutoReviewItem[]; total: number }>(
        `/ai/auto-review/queue?page=${queuePage}&page_size=${queuePageSize}` +
          (queueHumanStatus ? `&human_status=${encodeURIComponent(queueHumanStatus)}` : '') +
          (queueDecision ? `&decision=${encodeURIComponent(queueDecision)}` : '')
      );
      setQueue(res.data || []);
      setQueueTotal(res.total || 0);
    } catch (e) {
      console.error(e);
    } finally {
      if (!silent) setQueueLoading(false);
    }
  };

  const doQueueAction = async (id: number, actionKey: string, fn: () => Promise<any>) => {
    setQueueActionLoading((m) => ({ ...m, [id]: actionKey }));
    try {
      const updated = await fn();
      setDetailItem((prev) => (prev && prev.id === id ? { ...prev, ...updated } : prev));
      setQueue((rows) => rows.map((r) => (r.id === id ? { ...r, ...updated } : r)));
    } catch (e: any) {
      console.error(e);
      const data = e?.response?.data;
      toast.error(data?.error || data?.detail || '操作失败');
    } finally {
      setQueueActionLoading((m) => ({ ...m, [id]: null }));
    }
  };

  const loadHits = async (itemId: number, page: number = 1) => {
    setHitsLoading(true);
    try {
      const res = await api.get<any, { data: any[]; total: number; pattern_name?: string }>(
        `/ai/auto-review/queue/${itemId}/hits?page=${page}&page_size=${hitsPageSize}`
      );
      setHitsList(res.data || []);
      setHitsTotal(res.total || 0);
      setHitsPatternName((res as any).pattern_name || '');
      setHitsPage(page);
    } catch (e) {
      console.error(e);
      toast.error('加载命中记录失败');
    } finally {
      setHitsLoading(false);
    }
  };

  const openHitsModal = async (itemId: number) => {
    setHitsItemId(itemId);
    await loadHits(itemId, 1);
  };

  const refreshModels = async (force: boolean) => {
    const ep = (draftApi.api_endpoint || '').trim();
    const key = (draftApi.api_key || '').trim();
    if (!ep) { if (force) toast.warning('请先填写 API 端点'); return; }
    if (!key && !config?.api_key_set) { if (force) toast.warning('请先填写 API 密钥'); return; }
    const fetchKey = `${ep}::${key}`;
    if (!force && lastModelFetchKeyRef.current === fetchKey) return;
    lastModelFetchKeyRef.current = fetchKey;
    setModelLoading(true);
    try {
      const res = await api.post<any, { models: string[] }>('/ai/models', { api_endpoint: ep, api_key: key });
      const models = Array.isArray(res?.models) ? res.models.filter((m) => typeof m === 'string' && m.trim()) : [];
      setModelOptions(models);
      if (models.length > 0) {
        const cur = (draftApi.model || '').trim();
        if (!cur || !models.includes(cur)) setDraftApi((d) => ({ ...d, model: models[0] }));
      }
    } catch (e: any) {
      console.error(e);
      toast.error(e?.response?.data?.error || '刷新模型失败');
    } finally {
      setModelLoading(false);
    }
  };

  const saveApiConfig = async (patch: { api_endpoint: string; api_key: string; model: string }) => {
    if (!config) return;
    setSavingKey('api');
    try {
      const res = await api.put('/ai/config', { ...config, ...patch });
      setConfig(res.data || res);
      setModal(null);
      toast.success('保存成功');
    } catch (e: any) {
      toast.error(e?.response?.data?.error || '保存失败');
    } finally {
      setSavingKey(null);
    }
  };

  const patchConfig = async (patch: Partial<AIConfigData>, key: ModalKey | 'toggle') => {
    if (!config) return;
    setSavingKey(key);
    try {
      const res = await api.patch('/ai/config', patch);
      setConfig(res.data || res);
      if (key !== 'toggle') setModal(null);
      toast.success('保存成功');
    } catch (e: any) {
      toast.error(e?.response?.data?.error || '保存失败');
    } finally {
      setSavingKey(null);
    }
  };

  const openApiModal = () => {
    if (!config) return;
    setDraftApi({ api_endpoint: config.api_endpoint || '', api_key: config.api_key || '', model: '' });
    setModelOptions([]);
    lastModelFetchKeyRef.current = '';
    setModal('api');
  };

  const openThresholdModal = () => {
    setDraftThreshold(clamp01(Number(config?.security_threshold ?? 0.7)));
    setModal('threshold');
  };

  const openPromptsModal = () => {
    setDraftPrompts(config?.preset_prompts || '');
    setModal('prompts');
  };

  const closeModal = () => setModal(null);

  if (loading) return <Loading />;

  return (
    <div className="space-y-8 animate-fade-in">
      <div className="flex items-center gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-gray-900">AI研判</h1>
          <p className="text-gray-500 mt-1">ML-WAF 检测结果会自动提交到AI进行二次研判</p>
        </div>
      </div>

      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <span className="text-sm text-gray-600">状态</span>
            <select value={queueHumanStatus} onChange={(e) => { setQueuePage(1); setQueueHumanStatus(e.target.value); }}
              className="h-9 rounded-md border border-input bg-transparent px-3 text-sm">
              <option value="">全部</option>
              <option value="pending">pending</option>
              <option value="approved_block">approved_block</option>
              <option value="approved_whitelist">approved_whitelist</option>
              <option value="ignored">ignored</option>
            </select>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-sm text-gray-600">决策</span>
            <select value={queueDecision} onChange={(e) => { setQueuePage(1); setQueueDecision(e.target.value); }}
              className="h-9 rounded-md border border-input bg-transparent px-3 text-sm">
              <option value="">全部</option>
              <option value="need_review">need_review</option>
              <option value="auto_block">auto_block</option>
              <option value="ignored">ignored</option>
              <option value="none">none</option>
            </select>
          </div>
          <div className="text-sm text-gray-500">总计：{queueTotal}</div>
          <div className="ml-auto flex items-center gap-2">
            <Button variant="outline" onClick={() => loadQueue()} disabled={queueLoading}>刷新</Button>
          </div>
        </div>

        <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
          <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
            <table className="w-full text-xs">
              <thead className="bg-gray-50 border-b border-gray-200 sticky top-0 z-10">
                <tr>
                  <th className="px-2 py-2 text-left font-medium text-gray-600">时间</th>
                  <th className="px-2 py-2 text-left font-medium text-gray-600">站点</th>
                  <th className="px-2 py-2 text-left font-medium text-gray-600">请求</th>
                  <th className="px-2 py-2 text-left font-medium text-gray-600">综合分数</th>
                  <th className="px-2 py-2 text-left font-medium text-gray-600">研判状态</th>
                  <th className="px-2 py-2 text-left font-medium text-gray-600">AI建议</th>
                  <th className="px-2 py-2 text-left font-medium text-gray-600">状态</th>
                  <th className="px-2 py-2 text-left font-medium text-gray-600">人工风险</th>
                  <th className="px-2 py-2 text-left font-medium text-gray-600">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100">
              {queueLoading ? (
                <tr><td className="px-2 py-8 text-center" colSpan={9}><Loading size="sm" /></td></tr>
              ) : queue.length === 0 ? (
                <tr><td className="px-2 py-8 text-center text-gray-500" colSpan={9}>暂无记录</td></tr>
              ) : (
                queue.map((row) => {
                  const busy = queueActionLoading[row.id];
                  const isReviewed = row.human_status && row.human_status !== 'pending';
                  return (
                    <tr key={row.id} className="hover:bg-gray-50 transition-colors">
                      <td className="px-2 py-1.5 whitespace-nowrap text-gray-600">{new Date(row.created_at).toLocaleString()}</td>
                      <td className="px-2 py-1.5 text-gray-700">{row.site_domain || '-'}</td>
                      <td className="px-2 py-1.5 text-gray-700 max-w-[200px]">
                        <div className="font-medium truncate">{row.method} {row.path}</div>
                        {row.query && <div className="text-gray-400 truncate">?{row.query}</div>}
                      </td>
                      <td className="px-2 py-1.5 whitespace-nowrap"><RiskTag score={row.risk_score} /></td>
                      <td className="px-2 py-1.5 whitespace-nowrap"><ReviewStatusTag status={row.status} /></td>
                      <td className="px-2 py-1.5 whitespace-nowrap">
                        <span className={`inline-block px-1.5 py-0.5 rounded text-xs font-medium ${row.should_block ? 'bg-red-100 text-red-700' : 'bg-green-100 text-green-700'}`}>
                          {row.should_block ? '拦截' : '放行'}
                        </span>
                      </td>
                      <td className="px-2 py-1.5 whitespace-nowrap">
                        <span className={`inline-block px-1.5 py-0.5 rounded text-xs font-medium ${isReviewed ? 'bg-green-100 text-green-700' : 'bg-blue-100 text-blue-700'}`}>
                          {isReviewed ? '已检视' : '待检视'}
                        </span>
                      </td>
                      <td className="px-2 py-1.5 whitespace-nowrap">
                        <select value={row.human_risk_level || ''} disabled={!!busy}
                          onChange={(e) => doQueueAction(row.id, 'human-risk', () => api.post(`/ai/auto-review/queue/${row.id}/human-risk`, { risk_level: e.target.value }))}
                          className="h-6 rounded border border-gray-200 bg-transparent px-1 text-xs">
                          <option value="">-</option>
                          <option value="low">低</option>
                          <option value="medium">中</option>
                          <option value="high">高</option>
                        </select>
                      </td>
                      <td className="px-2 py-1.5">
                        <button onClick={() => setDetailItem(row)} className="text-blue-600 hover:text-blue-800 hover:underline">详情</button>
                      </td>
                    </tr>
                  );
                })
              )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="flex items-center justify-between text-sm">
          <div className="flex items-center gap-3 text-gray-500">
            <span>共 {queueTotal} 条，第 {queuePage} / {Math.max(1, Math.ceil(queueTotal / queuePageSize))} 页</span>
            <div className="flex items-center gap-1">
              <span>每页</span>
              <select value={queuePageSize} onChange={(e) => { setQueuePageSize(Number(e.target.value)); setQueuePage(1); }}
                className="h-7 px-1 border rounded text-sm">
                <option value={15}>15</option>
                <option value={30}>30</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
              </select>
              <span>条</span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="outline" disabled={queuePage <= 1} onClick={() => setQueuePage(1)} className="h-7 px-2">首页</Button>
            <Button size="sm" variant="outline" disabled={queuePage <= 1 || queueLoading} onClick={() => setQueuePage((p) => Math.max(1, p - 1))} className="h-7 px-2">上一页</Button>
            <Button size="sm" variant="outline" disabled={queueLoading || queuePage >= Math.ceil(queueTotal / queuePageSize)} onClick={() => setQueuePage((p) => p + 1)} className="h-7 px-2">下一页</Button>
            <Button size="sm" variant="outline" disabled={queuePage >= Math.ceil(queueTotal / queuePageSize)} onClick={() => setQueuePage(Math.ceil(queueTotal / queuePageSize))} className="h-7 px-2">末页</Button>
          </div>
        </div>
      </div>

      {/* 详情弹窗 */}
      {detailItem && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-[60] p-4">
          <Card className="w-full max-w-3xl max-h-[90vh] overflow-y-auto">
            <CardHeader className="border-b">
              <CardTitle>AI研判详情</CardTitle>
            </CardHeader>
            <CardContent className="space-y-6 py-6">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <div className="text-xs text-gray-500 mb-1">时间</div>
                  <div className="text-sm font-medium">{new Date(detailItem.created_at).toLocaleString()}</div>
                </div>
                <div>
                  <div className="text-xs text-gray-500 mb-1">站点</div>
                  <div className="text-sm font-medium">{detailItem.site_domain || '-'}</div>
                </div>
                <div>
                  <div className="text-xs text-gray-500 mb-1">请求方法</div>
                  <div className="text-sm font-medium">{detailItem.method}</div>
                </div>
                <div>
                  <div className="text-xs text-gray-500 mb-1">路径</div>
                  <div className="text-sm font-medium truncate">{detailItem.path}</div>
                </div>
                {detailItem.query && (
                  <div className="col-span-2">
                    <div className="text-xs text-gray-500 mb-1">查询参数</div>
                    <div className="text-sm font-mono bg-gray-50 p-2 rounded truncate">{detailItem.query}</div>
                  </div>
                )}
              </div>

              <div className="border-t pt-4">
                <div className="text-sm font-semibold mb-3">综合风控评分</div>
                <div className="grid grid-cols-2 gap-4">
                  <div className="flex items-center justify-between p-3 bg-gray-50 rounded">
                    <span className="text-sm text-gray-600">综合分数</span>
                    <div className="flex items-center gap-2">
                      <RiskTag score={detailItem.risk_score} />
                      <span className="text-lg font-bold">{Number(detailItem.risk_score || 0).toFixed(2)}</span>
                    </div>
                  </div>
                  <div className="flex items-center justify-between p-3 bg-gray-50 rounded">
                    <span className="text-sm text-gray-600">研判状态</span>
                    <ReviewStatusTag status={detailItem.status} />
                  </div>
                </div>
              </div>

              {/* 多维度风控评分 */}
              {(detailItem.env_risk_score != null || detailItem.request_risk_score != null || detailItem.response_risk_score != null) && (
                <div className="border-t pt-4">
                  <div className="text-sm font-semibold mb-3">多维度风控评分</div>
                  <div className="grid grid-cols-2 gap-3">
                    <div className="flex items-center justify-between p-3 bg-gray-50 rounded">
                      <span className="text-sm text-gray-600">环境风控</span>
                      <span className="font-semibold">{detailItem.env_risk_score != null ? Number(detailItem.env_risk_score).toFixed(2) : '-'}</span>
                    </div>
                    <div className="flex items-center justify-between p-3 bg-gray-50 rounded">
                      <span className="text-sm text-gray-600">请求风控</span>
                      <span className="font-semibold">{detailItem.request_risk_score != null ? Number(detailItem.request_risk_score).toFixed(2) : '-'}</span>
                    </div>
                    <div className="flex items-center justify-between p-3 bg-gray-50 rounded">
                      <span className="text-sm text-gray-600">响应风控</span>
                      <span className="font-semibold">{detailItem.response_risk_score != null ? Number(detailItem.response_risk_score).toFixed(2) : '-'}</span>
                    </div>
                    <div className="flex items-center justify-between p-3 bg-gray-50 rounded">
                      <span className="text-sm text-gray-600">基线偏离</span>
                      <span className="font-semibold">{detailItem.baseline_deviation != null ? Number(detailItem.baseline_deviation).toFixed(2) : '-'}</span>
                    </div>
                  </div>
                </div>
              )}

              {/* AI建议 */}
              <div className="border-t pt-4">
                <div className="text-sm font-semibold mb-3">AI建议</div>
                <div className="space-y-3">
                  <div className="flex items-center justify-between p-3 bg-gray-50 rounded">
                    <span className="text-sm text-gray-600">AI建议</span>
                    <span className={`px-3 py-1 rounded-md border text-sm font-medium ${detailItem.should_block ? 'bg-red-50 border-red-200 text-red-700' : 'bg-green-50 border-green-200 text-green-700'}`}>
                      {detailItem.should_block ? '拦截' : '放行'}
                    </span>
                  </div>
                  {detailItem.attack_type && (
                    <div className="flex items-center justify-between p-3 bg-gray-50 rounded">
                      <span className="text-sm text-gray-600">攻击类型</span>
                      <span className="text-sm font-medium">{getAttackTypeLabel(detailItem.attack_type)}</span>
                    </div>
                  )}
                  {detailItem.reason && (
                    <div className="p-3 bg-gray-50 rounded">
                      <div className="text-sm text-gray-600 mb-1">研判理由</div>
                      <div className="text-sm">{detailItem.reason}</div>
                    </div>
                  )}
                </div>
              </div>

              {/* 状态信息 */}
              <div className="border-t pt-4">
                <div className="text-sm font-semibold mb-3">处理状态</div>
                <div className="grid grid-cols-2 gap-3">
                  <div className="flex items-center justify-between p-3 bg-gray-50 rounded">
                    <span className="text-sm text-gray-600">处理状态</span>
                    <span className="text-sm font-medium">{detailItem.human_status || '-'}</span>
                  </div>
                  <div className="flex items-center justify-between p-3 bg-gray-50 rounded">
                    <span className="text-sm text-gray-600">决策</span>
                    <span className="text-sm font-medium">{detailItem.decision || '-'}</span>
                  </div>
                </div>
              </div>

              {/* 建议规则 */}
              {detailItem.suggest_pattern && (
                <div className="border-t pt-4">
                  <div className="text-sm font-semibold mb-3">建议规则</div>
                  <div className="p-3 bg-blue-50 rounded border border-blue-200 space-y-2">
                    {detailItem.suggest_pattern_type && <div><span className="text-xs text-gray-600">类型: </span><span className="text-sm font-mono">{detailItem.suggest_pattern_type}</span></div>}
                    <div><span className="text-xs text-gray-600">规则: </span><span className="text-sm font-mono">{detailItem.suggest_pattern}</span></div>
                    {detailItem.suggest_pattern_risk_level && <div><span className="text-xs text-gray-600">风险: </span><span className="text-sm">{detailItem.suggest_pattern_risk_level}</span></div>}
                  </div>
                </div>
              )}

              {/* 操作按钮 */}
              <div className="border-t pt-4 flex gap-2">
                {(() => {
                  const actionKey = queueActionLoading[detailItem.id];
                  const isBlocked = !!detailItem.block_pattern_enabled;
                  const isWhitelisted = ['approved_whitelist', 'ignored', 'allowed'].includes(detailItem.human_status || '');
                  const isObserving = (detailItem.human_status || '') === 'observing';
                  const blockLoading = actionKey === 'approve-block' || actionKey === 'push' || actionKey === 'pull';
                  const blockLabel = isBlocked ? (blockLoading ? '处理中...' : '取消黑名单') : (blockLoading ? '处理中...' : '加入黑名单');
                  const handleBlockClick = () => {
                    if (isBlocked && detailItem.block_pattern_id) {
                      return doQueueAction(detailItem.id, 'pull', () => api.post(`/ai/auto-review/queue/${detailItem.id}/pull-from-blocklist`, {}));
                    }
                    if (detailItem.block_pattern_id && !detailItem.block_pattern_enabled) {
                      return doQueueAction(detailItem.id, 'push', () => api.post(`/ai/auto-review/queue/${detailItem.id}/push-to-blocklist`, {}));
                    }
                    return doQueueAction(detailItem.id, 'approve-block', () => api.post(`/ai/auto-review/queue/${detailItem.id}/approve-block`, {}));
                  };
                  return (
                    <>
                      <Button variant="default" disabled={blockLoading || (!isBlocked && (isWhitelisted || isObserving))} onClick={handleBlockClick}>{blockLabel}</Button>
                      <Button variant="outline" disabled={!!actionKey || isBlocked || (!isWhitelisted && isObserving)}
                        onClick={() => isWhitelisted ? doQueueAction(detailItem.id, 'cancel-whitelist', () => api.post(`/ai/auto-review/queue/${detailItem.id}/cancel-whitelist`, {})) : doQueueAction(detailItem.id, 'ignore', () => api.post(`/ai/auto-review/queue/${detailItem.id}/ignore`, {}))}>
                        {actionKey === 'ignore' || actionKey === 'cancel-whitelist' ? '处理中...' : isWhitelisted ? '取消白名单' : '加入白名单'}
                      </Button>
                      <Button variant="outline" disabled={!!actionKey || isBlocked || (!isObserving && isWhitelisted)}
                        onClick={() => isObserving ? doQueueAction(detailItem.id, 'cancel-observing', () => api.post(`/ai/auto-review/queue/${detailItem.id}/cancel-observing`, {})) : doQueueAction(detailItem.id, 'observe', () => api.post(`/ai/auto-review/queue/${detailItem.id}/continue-observe`, {}))}>
                        {actionKey === 'observe' || actionKey === 'cancel-observing' ? '处理中...' : isObserving ? '取消继续观察' : '继续观察'}
                      </Button>
                      <Button variant="outline" className="ml-auto" onClick={() => setDetailItem(null)}>关闭</Button>
                    </>
                  );
                })()}
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* 命中记录弹窗 */}
      {hitsItemId && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-[60] p-4">
          <Card className="w-full max-w-6xl max-h-[90vh] overflow-y-auto">
            <CardHeader className="border-b">
              <CardTitle>命中记录 {hitsPatternName ? `（规则：${hitsPatternName}）` : ''}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4 py-4">
              {hitsLoading ? <Loading size="sm" /> : hitsList.length === 0 ? <div className="text-gray-500">暂无命中记录</div> : (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="text-left text-gray-500 border-b">
                        <th className="py-2 pr-3">时间</th>
                        <th className="py-2 pr-3">RayID</th>
                        <th className="py-2 pr-3">IP</th>
                        <th className="py-2 pr-3">方法</th>
                        <th className="py-2 pr-3">路径</th>
                        <th className="py-2 pr-3">响应码</th>
                        <th className="py-2">操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {hitsList.map((log: any) => (
                        <tr key={log.id} className="border-b last:border-b-0">
                          <td className="py-3 pr-3 whitespace-nowrap text-sm text-gray-700">{new Date(log.created_at).toLocaleString()}</td>
                          <td className="py-3 pr-3 whitespace-nowrap text-sm text-gray-700 font-mono">{log.ray_id?.slice(0, 12) || '-'}</td>
                          <td className="py-3 pr-3 whitespace-nowrap text-sm text-gray-700">{log.source_ip}</td>
                          <td className="py-3 pr-3 whitespace-nowrap text-sm text-gray-700">{log.request_method}</td>
                          <td className="py-3 pr-3 text-sm text-gray-700 truncate max-w-[200px]">{log.request_path}</td>
                          <td className="py-3 pr-3 whitespace-nowrap text-sm text-gray-700">{log.response_code}</td>
                          <td className="py-3 pr-3"><Button size="sm" variant="outline" onClick={() => setTrafficLogDetail(log)} className="text-xs">详情</Button></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <div className="flex items-center justify-between text-sm text-gray-600">
                <div>第 {hitsPage} 页 / 共 {Math.max(1, Math.ceil(hitsTotal / hitsPageSize))} 页</div>
                <div className="flex items-center gap-2">
                  <Button variant="outline" disabled={hitsPage <= 1 || hitsLoading} onClick={() => hitsItemId && loadHits(hitsItemId, Math.max(1, hitsPage - 1))}>上一页</Button>
                  <Button variant="outline" disabled={hitsLoading || hitsPage >= Math.ceil(hitsTotal / hitsPageSize)} onClick={() => hitsItemId && loadHits(hitsItemId, hitsPage + 1)}>下一页</Button>
                </div>
              </div>
              <div className="flex items-center justify-end gap-2"><Button variant="outline" onClick={() => setHitsItemId(null)}>关闭</Button></div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* 流量记录详情弹窗 */}
      {trafficLogDetail && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-[70] p-4">
          <Card className="w-full max-w-4xl max-h-[90vh] overflow-y-auto">
            <CardHeader className="border-b"><CardTitle>流量记录详情</CardTitle></CardHeader>
            <CardContent className="space-y-4 py-4">
              <div className="grid grid-cols-2 gap-4">
                <div><div className="text-xs text-gray-500 mb-1">时间</div><div className="text-sm font-medium">{new Date(trafficLogDetail.created_at).toLocaleString()}</div></div>
                <div><div className="text-xs text-gray-500 mb-1">RayID</div><div className="text-sm font-medium font-mono">{trafficLogDetail.ray_id || '-'}</div></div>
                <div><div className="text-xs text-gray-500 mb-1">IP</div><div className="text-sm font-medium">{trafficLogDetail.source_ip}</div></div>
                <div><div className="text-xs text-gray-500 mb-1">响应码</div><div className="text-sm font-medium">{trafficLogDetail.response_code}</div></div>
              </div>
              <div className="border-t pt-4">
                <div className="text-sm font-semibold mb-3">请求信息</div>
                <div className="space-y-3">
                  <div><div className="text-xs text-gray-500 mb-1">方法</div><div className="text-sm font-medium">{trafficLogDetail.request_method}</div></div>
                  <div><div className="text-xs text-gray-500 mb-1">路径</div><div className="text-sm font-mono bg-gray-50 p-2 rounded break-words">{trafficLogDetail.request_path}</div></div>
                  {trafficLogDetail.request_query && <div><div className="text-xs text-gray-500 mb-1">查询参数</div><div className="text-sm font-mono bg-gray-50 p-2 rounded break-words">{trafficLogDetail.request_query}</div></div>}
                  {trafficLogDetail.request_headers && <div><div className="text-xs text-gray-500 mb-1">请求头</div><div className="text-xs font-mono bg-gray-50 p-2 rounded break-words max-h-[150px] overflow-auto">{trafficLogDetail.request_headers}</div></div>}
                  {trafficLogDetail.request_body && <div><div className="text-xs text-gray-500 mb-1">请求体</div><div className="text-xs font-mono bg-gray-50 p-2 rounded break-words max-h-[150px] overflow-auto">{trafficLogDetail.request_body}</div></div>}
                </div>
              </div>
              <div className="flex items-center justify-end gap-2 pt-4"><Button variant="outline" onClick={() => setTrafficLogDetail(null)}>关闭</Button></div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
