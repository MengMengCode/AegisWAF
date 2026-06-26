import { useEffect, useState } from 'react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Card, CardContent } from '../components/ui/card';
import { Input } from '../components/ui/input';
import Loading from '../components/Loading';
import { getCountryFlag, getCountryName } from '../lib/countryFlag';
import { useToast } from '../components/ui/toast';
import { MLDetectionLog, DetectionStats, formatRayId } from './mlwaf-types';

export default function MLWAFLogs() {
  const toast = useToast();

  const [logs, setLogs] = useState<MLDetectionLog[]>([]);
  const [logsTotal, setLogsTotal] = useState(0);
  const [logsPage, setLogsPage] = useState(1);
  const [logsPageSize, setLogsPageSize] = useState(15);
  const [logsLoading, setLogsLoading] = useState(false);
  const [stats, setStats] = useState<DetectionStats | null>(null);
  const [filterDecision, setFilterDecision] = useState('');
  const [detailLog, setDetailLog] = useState<MLDetectionLog | null>(null);

  // 搜索筛选
  const [filterRayId, setFilterRayId] = useState('');
  const [filterIP, setFilterIP] = useState('');
  const [filterMinScore, setFilterMinScore] = useState('');
  const [filterMaxScore, setFilterMaxScore] = useState('');
  const [filterChallengePassed, setFilterChallengePassed] = useState('');
  const [filterChallengeLevel, setFilterChallengeLevel] = useState('');
  const [filterMinLatency, setFilterMinLatency] = useState('');
  const [filterMaxLatency, setFilterMaxLatency] = useState('');
  const [filterStartTime, setFilterStartTime] = useState('');
  const [filterEndTime, setFilterEndTime] = useState('');

  // 批量选择
  const [selectedLogIds, setSelectedLogIds] = useState<Set<number>>(new Set());
  const [batchActionLoading, setBatchActionLoading] = useState(false);

  useEffect(() => {
    loadLogs();
    loadStats();
  }, [logsPage, logsPageSize, filterDecision]);

  const loadLogs = async (silent = false) => {
    if (!silent) setLogsLoading(true);
    try {
      const params: Record<string, unknown> = { page: logsPage, page_size: logsPageSize };
      if (filterDecision) params.decision = filterDecision;
      if (filterRayId) params.ray_id = filterRayId;
      if (filterIP) params.source_ip = filterIP;
      if (filterMinScore) params.min_score = filterMinScore;
      if (filterMaxScore) params.max_score = filterMaxScore;
      if (filterChallengePassed) params.challenge_passed = filterChallengePassed;
      if (filterChallengeLevel) params.challenge_level = filterChallengeLevel;
      if (filterMinLatency) params.min_latency = filterMinLatency;
      if (filterMaxLatency) params.max_latency = filterMaxLatency;
      if (filterStartTime) params.start_time = filterStartTime;
      if (filterEndTime) params.end_time = filterEndTime;
      const res = await api.get<any, { data: MLDetectionLog[]; total: number }>('/ai/ml-waf/logs', { params });
      setLogs(res.data || []);
      setLogsTotal(res.total || 0);
      if (!silent) setSelectedLogIds(new Set());
    } catch { /* ignore */ } finally {
      if (!silent) setLogsLoading(false);
    }
  };

  const loadStats = async () => {
    try {
      const res = await api.get('/ai/ml-waf/logs/stats');
      setStats(res.data || res);
    } catch { /* ignore */ }
  };

  const labelLog = async (id: number, label: string) => {
    try {
      await api.put(`/ai/ml-waf/logs/${id}/label`, { label });
      loadLogs(true);
    } catch {
      toast.error('标注失败');
    }
  };

  const resetFilters = () => {
    setFilterRayId(''); setFilterIP(''); setFilterMinScore(''); setFilterMaxScore('');
    setFilterDecision(''); setFilterChallengeLevel(''); setFilterChallengePassed('');
    setFilterMinLatency(''); setFilterMaxLatency(''); setFilterStartTime(''); setFilterEndTime('');
    setLogsPage(1);
    setTimeout(() => loadLogs(), 0);
  };

  return (
    <div className="space-y-4">
      {/* 统计卡片 */}
      {stats && (
        <div className="grid grid-cols-3 gap-3">
          <Card className="cursor-pointer hover:bg-gray-50" onClick={() => { setFilterDecision(''); setLogsPage(1); loadLogs(); }}>
            <CardContent className="py-3 text-center">
              <div className="text-lg font-bold">{stats.total}</div>
              <div className="text-xs text-gray-500">总数</div>
            </CardContent>
          </Card>
          <Card className="cursor-pointer hover:bg-gray-50" onClick={() => { setFilterDecision('challenge'); setLogsPage(1); }}>
            <CardContent className="py-3 text-center">
              <div className="text-lg font-bold text-orange-600">{stats.challenge}</div>
              <div className="text-xs text-gray-500">挑战</div>
            </CardContent>
          </Card>
          <Card className="cursor-pointer hover:bg-gray-50" onClick={() => { setFilterDecision('allow'); setLogsPage(1); }}>
            <CardContent className="py-3 text-center">
              <div className="text-lg font-bold text-green-600">{stats.allow}</div>
              <div className="text-xs text-gray-500">放行</div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* 搜索筛选区域 */}
      <Card>
        <CardContent className="py-3">
          <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3">
            <div>
              <label className="block text-xs text-gray-500 mb-1">Ray ID</label>
              <Input type="text" value={filterRayId} onChange={(e) => setFilterRayId(e.target.value)} placeholder="搜索Ray ID" className="h-8 text-sm" />
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">来源IP</label>
              <Input type="text" value={filterIP} onChange={(e) => setFilterIP(e.target.value)} placeholder="搜索IP" className="h-8 text-sm" />
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">风险分(最小)</label>
              <Input type="number" value={filterMinScore} onChange={(e) => setFilterMinScore(e.target.value)} placeholder="0" className="h-8 text-sm" />
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">风险分(最大)</label>
              <Input type="number" value={filterMaxScore} onChange={(e) => setFilterMaxScore(e.target.value)} placeholder="100" className="h-8 text-sm" />
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">决策</label>
              <select value={filterDecision} onChange={(e) => setFilterDecision(e.target.value)} className="h-8 w-full text-sm border rounded px-2">
                <option value="">全部</option>
                <option value="challenge">挑战</option>
                <option value="allow">放行</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">验证级别</label>
              <select value={filterChallengeLevel} onChange={(e) => setFilterChallengeLevel(e.target.value)} className="h-8 w-full text-sm border rounded px-2">
                <option value="">全部</option>
                <option value="easy">简单</option>
                <option value="medium">中等</option>
                <option value="hard">困难</option>
                <option value="extreme">极限</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">挑战结果</label>
              <select value={filterChallengePassed} onChange={(e) => setFilterChallengePassed(e.target.value)} className="h-8 w-full text-sm border rounded px-2">
                <option value="">全部</option>
                <option value="true">通过</option>
                <option value="false">未通过</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">耗时(最小ms)</label>
              <Input type="number" value={filterMinLatency} onChange={(e) => setFilterMinLatency(e.target.value)} placeholder="0" className="h-8 text-sm" />
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">耗时(最大ms)</label>
              <Input type="number" value={filterMaxLatency} onChange={(e) => setFilterMaxLatency(e.target.value)} placeholder="1000" className="h-8 text-sm" />
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">开始时间</label>
              <Input type="datetime-local" value={filterStartTime} onChange={(e) => setFilterStartTime(e.target.value)} className="h-8 text-sm" />
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">结束时间</label>
              <Input type="datetime-local" value={filterEndTime} onChange={(e) => setFilterEndTime(e.target.value)} className="h-8 text-sm" />
            </div>
            <div className="flex items-end gap-2">
              <Button size="sm" onClick={() => { setLogsPage(1); loadLogs(); }} className="h-8">搜索</Button>
              <Button size="sm" variant="outline" onClick={resetFilters} className="h-8">重置</Button>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* 批量操作栏 */}
      {selectedLogIds.size > 0 && (
        <div className="flex items-center gap-3 p-3 bg-blue-50 border border-blue-200 rounded-lg">
          <span className="text-sm text-blue-700">已选择 {selectedLogIds.size} 条记录</span>
          <Button size="sm" variant="outline" onClick={async () => {
            if (!confirm(`确定要将 ${selectedLogIds.size} 条记录提交AI研判吗？`)) return;
            setBatchActionLoading(true);
            try {
              await api.post('/ai/ml-waf/logs/batch-ai-review', { ids: Array.from(selectedLogIds) });
              toast.success('已提交AI研判队列');
              setSelectedLogIds(new Set());
              loadLogs();
            } catch (e: any) {
              toast.error(e?.response?.data?.error || '操作失败');
            } finally {
              setBatchActionLoading(false);
            }
          }} disabled={batchActionLoading} className="text-purple-600 border-purple-300 hover:bg-purple-50">
            {batchActionLoading ? '处理中...' : 'AI研判'}
          </Button>
          <Button size="sm" variant="outline" onClick={async () => {
            if (!confirm(`确定要为 ${selectedLogIds.size} 条记录创建攻击者画像吗？`)) return;
            setBatchActionLoading(true);
            try {
              const res = await api.post<any, { profile_id?: number }>('/ai/ml-waf/logs/batch-profile', { ids: Array.from(selectedLogIds) });
              toast.success(`已创建攻击者画像任务，ID: ${res.profile_id}`);
              setSelectedLogIds(new Set());
            } catch (e: any) {
              toast.error(e?.response?.data?.error || '操作失败');
            } finally {
              setBatchActionLoading(false);
            }
          }} disabled={batchActionLoading} className="text-orange-600 border-orange-300 hover:bg-orange-50">
            {batchActionLoading ? '处理中...' : 'AI攻击者画像'}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setSelectedLogIds(new Set())} className="ml-auto text-gray-500">
            取消选择
          </Button>
        </div>
      )}

      {/* 日志列表 */}
      <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
          <table className="w-full text-xs">
            <thead className="bg-gray-50 border-b border-gray-200 sticky top-0 z-10">
              <tr>
                <th className="px-2 py-2 text-left">
                  <input type="checkbox" checked={logs.length > 0 && selectedLogIds.size === logs.length}
                    onChange={(e) => {
                      if (e.target.checked) setSelectedLogIds(new Set(logs.map(l => l.id)));
                      else setSelectedLogIds(new Set());
                    }} className="rounded w-3.5 h-3.5" />
                </th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">时间</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">Ray ID</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">来源IP</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">请求</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">风险</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">验证级别</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">状态</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">耗时</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">标注</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {logsLoading ? (
                <tr><td className="px-2 py-8 text-center" colSpan={11}><Loading size="sm" /></td></tr>
              ) : logs.length === 0 ? (
                <tr><td className="px-2 py-8 text-center text-gray-500" colSpan={11}>暂无检测日志</td></tr>
              ) : (
                logs.map((log) => (
                  <tr key={log.id} className={`hover:bg-gray-50 transition-colors ${selectedLogIds.has(log.id) ? 'bg-blue-50' : ''}`}>
                    <td className="px-2 py-1.5">
                      <input type="checkbox" checked={selectedLogIds.has(log.id)}
                        onChange={(e) => {
                          const newSet = new Set(selectedLogIds);
                          if (e.target.checked) newSet.add(log.id);
                          else newSet.delete(log.id);
                          setSelectedLogIds(newSet);
                        }} className="rounded w-3.5 h-3.5" />
                    </td>
                    <td className="px-2 py-1.5 whitespace-nowrap text-gray-600">
                      {new Date(log.created_at).toLocaleString()}
                    </td>
                    <td className="px-2 py-1.5 whitespace-nowrap">
                      <span className="font-mono text-gray-500" title={log.ray_id || ''}>{formatRayId(log.ray_id)}</span>
                    </td>
                    <td className="px-2 py-1.5 whitespace-nowrap">
                      <div className="flex items-center gap-1">
                        {log.source_country && log.source_country !== 'Unknown' && (
                          <span className="text-base" title={getCountryName(log.source_country)}>{getCountryFlag(log.source_country)}</span>
                        )}
                        <span className="font-mono text-gray-900">{log.source_ip}</span>
                      </div>
                    </td>
                    <td className="px-2 py-1.5 text-gray-700 max-w-[200px]">
                      <div className="font-medium truncate">{log.method} {log.path}</div>
                      {log.query_string && <div className="text-gray-400 truncate">?{log.query_string}</div>}
                    </td>
                    <td className="px-2 py-1.5 whitespace-nowrap">
                      <span className={`inline-block px-1.5 py-0.5 rounded text-xs font-medium ${
                        log.risk_score >= 85 ? 'bg-red-100 text-red-700' :
                        log.risk_score >= 70 ? 'bg-orange-100 text-orange-700' :
                        log.risk_score >= 60 ? 'bg-yellow-100 text-yellow-700' :
                        'bg-green-100 text-green-700'
                      }`}>
                        {log.risk_score.toFixed(0)}
                      </span>
                    </td>
                    <td className="px-2 py-1.5 whitespace-nowrap">
                      {log.decision === 'challenge' && log.challenge_level ? (
                        <span className={`inline-block px-1.5 py-0.5 rounded text-xs font-medium ${
                          log.challenge_level === 'extreme' ? 'bg-purple-100 text-purple-700' :
                          log.challenge_level === 'hard' ? 'bg-red-100 text-red-700' :
                          log.challenge_level === 'medium' ? 'bg-amber-100 text-amber-700' :
                          'bg-green-100 text-green-700'
                        }`} title={
                          log.challenge_level === 'extreme' ? '20-40秒' :
                          log.challenge_level === 'hard' ? '10-20秒' :
                          log.challenge_level === 'medium' ? '5-10秒' :
                          log.challenge_level === 'easy' ? '2-4秒' : ''
                        }>
                          {log.challenge_level === 'extreme' ? '极限' :
                           log.challenge_level === 'hard' ? '困难' :
                           log.challenge_level === 'medium' ? '中等' :
                           log.challenge_level === 'easy' ? '简单' : '放行'}
                        </span>
                      ) : (
                        <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-green-100 text-green-700">放行</span>
                      )}
                    </td>
                    <td className="px-2 py-1.5 whitespace-nowrap">
                      {log.decision === 'challenge' ? (
                        log.challenge_status === 'passed' ? (
                          <span className="text-xs text-green-600">已通过</span>
                        ) : log.challenge_status === 'failed' ? (
                          <span className="text-xs text-red-500">已失败</span>
                        ) : log.challenge_status === 'pending' ? (
                          <span className="text-xs text-orange-500">挑战中</span>
                        ) : (
                          <span className="text-xs text-gray-400">-</span>
                        )
                      ) : (
                        <span className="text-gray-300">-</span>
                      )}
                    </td>
                    <td className="px-2 py-1.5 whitespace-nowrap text-gray-500">
                      {log.decision === 'challenge' && log.challenge_status === 'passed' && log.challenge_time_ms ? (
                        <span className={`text-xs ${
                          log.challenge_time_ms < 1000 ? 'text-red-600 font-medium' :
                          log.challenge_time_ms > 60000 ? 'text-orange-500' :
                          'text-green-600'
                        }`}>
                          {log.challenge_time_ms >= 1000 
                            ? `${(log.challenge_time_ms / 1000).toFixed(1)}s` 
                            : `${log.challenge_time_ms}ms`}
                        </span>
                      ) : log.decision === 'challenge' && log.challenge_status === 'pending' ? (
                        <span className="text-xs text-gray-400">等待中</span>
                      ) : (
                        <span className="text-gray-300">-</span>
                      )}
                    </td>
                    <td className="px-2 py-1.5 whitespace-nowrap">
                      {log.human_label ? (
                        <span className={`text-xs ${log.human_label === 'attack' ? 'text-red-600' : 'text-green-600'}`}>
                          {log.human_label === 'attack' ? '攻击' : '正常'}
                        </span>
                      ) : (
                        <span className="text-gray-300">-</span>
                      )}
                    </td>
                    <td className="px-2 py-1.5">
                      <button onClick={() => setDetailLog(log)} className="text-blue-600 hover:text-blue-800 hover:underline">
                        详情
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* 分页 */}
      <div className="flex items-center justify-between text-sm">
        <div className="flex items-center gap-3 text-gray-500">
          <span>共 {logsTotal} 条，第 {logsPage} / {Math.max(1, Math.ceil(logsTotal / logsPageSize))} 页</span>
          <div className="flex items-center gap-1">
            <span>每页</span>
            <select value={logsPageSize} onChange={(e) => { setLogsPageSize(Number(e.target.value)); setLogsPage(1); }}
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
          <Button size="sm" variant="outline" disabled={logsPage <= 1} onClick={() => setLogsPage(1)} className="h-7 px-2">首页</Button>
          <Button size="sm" variant="outline" disabled={logsPage <= 1} onClick={() => setLogsPage(logsPage - 1)} className="h-7 px-2">上一页</Button>
          <div className="flex items-center gap-1">
            <span className="text-gray-500">跳转</span>
            <input type="number" min={1} max={Math.max(1, Math.ceil(logsTotal / logsPageSize))}
              className="w-14 h-7 text-center border rounded text-sm"
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  const val = parseInt((e.target as HTMLInputElement).value);
                  const maxPage = Math.max(1, Math.ceil(logsTotal / logsPageSize));
                  if (val >= 1 && val <= maxPage) setLogsPage(val);
                }
              }}
              placeholder={String(logsPage)} />
            <span className="text-gray-500">页</span>
          </div>
          <Button size="sm" variant="outline" disabled={logsPage >= Math.ceil(logsTotal / logsPageSize)} onClick={() => setLogsPage(logsPage + 1)} className="h-7 px-2">下一页</Button>
          <Button size="sm" variant="outline" disabled={logsPage >= Math.ceil(logsTotal / logsPageSize)} onClick={() => setLogsPage(Math.ceil(logsTotal / logsPageSize))} className="h-7 px-2">末页</Button>
        </div>
      </div>

      {/* 详情弹窗 */}
      {detailLog && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => setDetailLog(null)}>
          <div className="bg-white rounded-lg w-full max-w-2xl max-h-[80vh] overflow-auto m-4" onClick={(e) => e.stopPropagation()}>
            <div className="sticky top-0 bg-white border-b px-4 py-3 flex items-center justify-between">
              <h3 className="font-medium">检测详情 #{detailLog.id}</h3>
              <button onClick={() => setDetailLog(null)} className="text-gray-400 hover:text-gray-600">✕</button>
            </div>
            <div className="p-4 space-y-4 text-sm">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <div className="text-xs text-gray-500">时间</div>
                  <div>{new Date(detailLog.created_at).toLocaleString()}</div>
                </div>
                <div>
                  <div className="text-xs text-gray-500">来源IP</div>
                  <div className="font-mono">{detailLog.source_ip}</div>
                </div>
                <div>
                  <div className="text-xs text-gray-500">站点</div>
                  <div>{detailLog.site_domain || '-'}</div>
                </div>
                <div>
                  <div className="text-xs text-gray-500">Ray ID</div>
                  <div className="font-mono text-xs">{detailLog.ray_id}</div>
                </div>
              </div>

              <div>
                <div className="text-xs text-gray-500 mb-1">请求</div>
                <div className="bg-gray-50 p-2 rounded font-mono text-xs break-all">
                  {detailLog.method} {detailLog.path}
                  {detailLog.query_string && `?${detailLog.query_string}`}
                </div>
              </div>

              <div className="grid grid-cols-4 gap-2">
                <div className="bg-gray-50 p-2 rounded text-center">
                  <div className="text-xs text-gray-500">风险分</div>
                  <div className="font-bold text-lg">{detailLog.risk_score.toFixed(0)}</div>
                </div>
                <div className="bg-blue-50 p-2 rounded text-center">
                  <div className="text-xs text-gray-500">LightGBM</div>
                  <div className="font-mono">{detailLog.lgb_score.toFixed(0)}</div>
                </div>
                <div className="bg-purple-50 p-2 rounded text-center">
                  <div className="text-xs text-gray-500">IF</div>
                  <div className="font-mono">{detailLog.if_score.toFixed(0)}</div>
                </div>
                <div className="bg-green-50 p-2 rounded text-center">
                  <div className="text-xs text-gray-500">LR</div>
                  <div className="font-mono">{detailLog.lr_score.toFixed(0)}</div>
                </div>
              </div>

              {/* 操作按钮区域 */}
              <div className="flex flex-wrap items-center gap-2 pt-4 border-t">
                <div className="flex items-center gap-2 ml-auto">
                  <span className="text-xs text-gray-500">人工标注：</span>
                  {detailLog.human_label === 'attack' ? (
                    <>
                      <span className="text-xs px-2 py-1 rounded bg-red-100 text-red-700 border border-red-200">已标为攻击</span>
                      <Button size="sm" variant="outline" onClick={() => { labelLog(detailLog.id, ''); setDetailLog(null); }}>取消标注</Button>
                    </>
                  ) : detailLog.human_label === 'normal' ? (
                    <>
                      <span className="text-xs px-2 py-1 rounded bg-green-100 text-green-700 border border-green-200">已标为正常</span>
                      <Button size="sm" variant="outline" onClick={() => { labelLog(detailLog.id, ''); setDetailLog(null); }}>取消标注</Button>
                    </>
                  ) : (
                    <>
                      <Button size="sm" variant="outline" onClick={() => { labelLog(detailLog.id, 'attack'); setDetailLog(null); }}
                        className="text-red-600 hover:text-red-700">标为攻击</Button>
                      <Button size="sm" variant="outline" onClick={() => { labelLog(detailLog.id, 'normal'); setDetailLog(null); }}
                        className="text-green-600 hover:text-green-700">标为正常</Button>
                    </>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
