import { useEffect, useMemo, useState } from 'react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import Loading from '../components/Loading';
import { useDialog } from '../components/ui/dialogProvider';
import { useToast } from '../components/ui/toast';
import { RefreshCw, X, User } from 'lucide-react';

interface ProfileItem {
  id: number;
  site_domain: string;
  total_hits: number;
  blocked_count: number;
  unique_ips: number;
  unique_rayids: number;
  unique_paths: number;
  status: string;
  error?: string;
  ai_profile?: string;
  stats_json?: string;
  created_at: string;
}

const threatLevelColors: Record<string, string> = {
  low: 'bg-gray-100 text-gray-700',
  medium: 'bg-yellow-100 text-yellow-700',
  high: 'bg-orange-100 text-orange-700',
  critical: 'bg-red-100 text-red-700',
};

export default function AttackerProfiles() {
  const dialog = useDialog();
  const toast = useToast();
  const [loading, setLoading] = useState(true);

  const [list, setList] = useState<ProfileItem[]>([]);
  const [listLoading, setListLoading] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);
  const [total, setTotal] = useState(0);
  const [statusFilter, setStatusFilter] = useState('');

  const [detailItem, setDetailItem] = useState<ProfileItem | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const totalPages = useMemo(() => Math.max(1, Math.ceil(total / pageSize)), [total, pageSize]);

  // 加载列表
  const loadList = async () => {
    setListLoading(true);
    try {
      const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
      if (statusFilter) params.append('status', statusFilter);
      const res = await api.get<any, { data: ProfileItem[]; total: number }>(`/attacker-profiles?${params}`);
      setList(res.data || []);
      setTotal(res.total || 0);
    } catch (e) {
      console.error(e);
      setList([]);
    } finally {
      setListLoading(false);
    }
  };

  useEffect(() => {
    loadList().finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    loadList();
  }, [page, statusFilter]);

  // 定时刷新
  useEffect(() => {
    const timer = setInterval(async () => {
      try {
        const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
        if (statusFilter) params.append('status', statusFilter);
        const res = await api.get<any, { data: ProfileItem[]; total: number }>(`/attacker-profiles?${params}`);
        setList(res.data || []);
        setTotal(res.total || 0);
      } catch {}
    }, 10000);
    return () => clearInterval(timer);
  }, [page, pageSize, statusFilter]);

  const openDetail = async (item: ProfileItem) => {
    setDetailLoading(true);
    setDetailItem(item);
    try {
      const res = await api.get<any, ProfileItem>(`/attacker-profiles/${item.id}`);
      setDetailItem(res);
    } catch (e) {
      console.error(e);
    } finally {
      setDetailLoading(false);
    }
  };

  const deleteProfile = async (id: number) => {
    if (await dialog.confirm({ title: '删除确认', message: '确定要删除这个画像任务吗？' })) {
      try {
        await api.delete(`/attacker-profiles/${id}`);
        loadList();
        if (detailItem?.id === id) setDetailItem(null);
      } catch (e: any) {
        toast.error(e?.response?.data?.error || '删除失败');
      }
    }
  };

  const retryProfile = async (id: number) => {
    try {
      await api.post(`/attacker-profiles/${id}/retry`);
      loadList();
    } catch (e: any) {
      toast.error(e?.response?.data?.error || '操作失败');
    }
  };

  const parseProfile = (json?: string) => {
    if (!json) return null;
    try {
      // 去掉可能的 markdown 代码块标记
      let cleaned = json.trim();
      if (cleaned.startsWith('```json')) {
        cleaned = cleaned.slice(7);
      } else if (cleaned.startsWith('```')) {
        cleaned = cleaned.slice(3);
      }
      if (cleaned.endsWith('```')) {
        cleaned = cleaned.slice(0, -3);
      }
      cleaned = cleaned.trim();
      return JSON.parse(cleaned);
    } catch {
      return null;
    }
  };

  const parseStats = (json?: string) => {
    if (!json) return null;
    try {
      return JSON.parse(json);
    } catch {
      return null;
    }
  };

  const formatTime = (t?: string) => {
    if (!t) return '-';
    try {
      return new Date(t).toLocaleString('zh-CN');
    } catch {
      return t;
    }
  };

  const renderStatus = (status: string) => {
    switch (status) {
      case 'pending':
        return <span className="px-1.5 py-0.5 rounded text-xs bg-gray-100 text-gray-600">等待中</span>;
      case 'running':
        return <span className="px-1.5 py-0.5 rounded text-xs bg-blue-100 text-blue-600">分析中</span>;
      case 'success':
        return <span className="px-1.5 py-0.5 rounded text-xs bg-green-100 text-green-600">已完成</span>;
      case 'failed':
        return <span className="px-1.5 py-0.5 rounded text-xs bg-red-100 text-red-600">失败</span>;
      default:
        return <span className="px-1.5 py-0.5 rounded text-xs bg-gray-100 text-gray-600">{status}</span>;
    }
  };

  if (loading) {
    return <Loading />;
  }

  return (
    <div className="space-y-6 animate-fade-in">
      <div>
        <h1 className="text-2xl font-semibold text-gray-900">AI攻击者画像</h1>
        <p className="text-gray-500 text-sm mt-1">从攻击日志中勾选记录，智能分析攻击者行为模式</p>
      </div>

      {/* 画像列表 */}
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-3">
          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setPage(1);
            }}
            className="h-8 rounded-md border border-gray-200 bg-white px-3 text-sm"
          >
            <option value="">全部状态</option>
            <option value="pending">等待中</option>
            <option value="running">分析中</option>
            <option value="success">已完成</option>
            <option value="failed">失败</option>
          </select>
          <span className="text-sm text-gray-500">共 {total} 条</span>
        </div>
        <Button variant="outline" size="sm" onClick={loadList} disabled={listLoading}>
          <RefreshCw className={`w-4 h-4 mr-1 ${listLoading ? 'animate-spin' : ''}`} />
          刷新
        </Button>
      </div>

      {listLoading && list.length === 0 ? (
        <Loading />
      ) : list.length === 0 ? (
        <div className="text-center py-12 text-gray-500 bg-white border rounded-lg">
          <User className="w-12 h-12 mx-auto mb-4 text-gray-300" />
          <p>暂无画像任务</p>
          <p className="text-sm mt-1">从「攻击日志」页面勾选日志创建画像</p>
        </div>
      ) : (
        <>
          <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
            <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
              <table className="w-full text-xs">
                <thead className="bg-gray-50 border-b border-gray-200 sticky top-0 z-10">
                  <tr>
                    <th className="px-2 py-2 text-left font-medium text-gray-600">画像时间</th>
                    <th className="px-2 py-2 text-left font-medium text-gray-600">站点</th>
                    <th className="px-2 py-2 text-left font-medium text-gray-600">特征数量</th>
                    <th className="px-2 py-2 text-left font-medium text-gray-600">结果</th>
                    <th className="px-2 py-2 text-center font-medium text-gray-600 w-32">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-100">
                  {list.map((item) => (
                    <tr key={item.id} className="hover:bg-gray-50 transition-colors">
                      <td className="px-2 py-1.5 text-gray-600">{formatTime(item.created_at)}</td>
                      <td className="px-2 py-1.5 text-gray-700">{item.site_domain || '-'}</td>
                      <td className="px-2 py-1.5">
                        <span className="font-medium text-blue-600">{item.total_hits}</span>
                        <span className="text-gray-400 ml-1">条日志</span>
                      </td>
                      <td className="px-2 py-1.5">
                        <div className="flex items-center gap-2">
                          {renderStatus(item.status)}
                          {item.status === 'failed' && item.error && (
                            <span
                              className="text-red-500 truncate max-w-[150px] cursor-help"
                              title={item.error}
                            >
                              {item.error.length > 20 ? item.error.slice(0, 20) + '...' : item.error}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-2 py-1.5 text-center">
                        <div className="flex items-center justify-center gap-1">
                          {item.status === 'success' && (
                            <button
                              onClick={() => openDetail(item)}
                              className="text-blue-600 hover:text-blue-800 hover:underline"
                            >
                              查看报告
                            </button>
                          )}
                          {item.status === 'failed' && (
                            <button
                              onClick={() => retryProfile(item.id)}
                              className="text-orange-600 hover:text-orange-800 hover:underline"
                            >
                              重新生成
                            </button>
                          )}
                          {(item.status === 'success' || item.status === 'failed') && (
                            <span className="text-gray-300 mx-1">|</span>
                          )}
                          <button
                            onClick={() => deleteProfile(item.id)}
                            className="text-red-500 hover:text-red-700 hover:underline"
                          >
                            删除
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
          {/* 分页 */}
          <div className="flex items-center justify-between text-sm mt-4">
            <div className="flex items-center gap-3 text-gray-500">
              <span>共 {total} 条，第 {page} / {totalPages} 页</span>
              <div className="flex items-center gap-1">
                <span>每页</span>
                <select
                  value={pageSize}
                  onChange={(e) => { setPageSize(Number(e.target.value)); setPage(1); }}
                  className="h-7 px-1 border rounded text-sm"
                >
                  <option value={15}>15</option>
                  <option value={30}>30</option>
                  <option value={50}>50</option>
                  <option value={100}>100</option>
                </select>
                <span>条</span>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => setPage(1)} className="h-7 px-2">
                首页
              </Button>
              <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => setPage(page - 1)} className="h-7 px-2">
                上一页
              </Button>
              <div className="flex items-center gap-1">
                <span className="text-gray-500">跳转</span>
                <input
                  type="number"
                  min={1}
                  max={totalPages}
                  className="w-14 h-7 text-center border rounded text-sm"
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      const val = parseInt((e.target as HTMLInputElement).value);
                      if (val >= 1 && val <= totalPages) {
                        setPage(val);
                      }
                    }
                  }}
                  placeholder={String(page)}
                />
                <span className="text-gray-500">页</span>
              </div>
              <Button size="sm" variant="outline" disabled={page >= totalPages} onClick={() => setPage(page + 1)} className="h-7 px-2">
                下一页
              </Button>
              <Button size="sm" variant="outline" disabled={page >= totalPages} onClick={() => setPage(totalPages)} className="h-7 px-2">
                末页
              </Button>
            </div>
          </div>
        </>
      )}

      {/* 详情弹窗 */}
      {detailItem && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50"
          onClick={() => setDetailItem(null)}
        >
          <div
            className="bg-white rounded-xl shadow-2xl w-full max-w-4xl max-h-[90vh] overflow-hidden flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-6 py-4 border-b flex items-center justify-between bg-gray-50">
              <div className="flex items-center gap-3">
                <span className="text-lg font-semibold">画像报告</span>
                {renderStatus(detailItem.status)}
              </div>
              <button onClick={() => setDetailItem(null)} className="text-gray-400 hover:text-gray-600">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto p-6 space-y-6 animate-fade-in">
              {detailLoading ? (
                <Loading />
              ) : detailItem.status === 'failed' ? (
                <div className="text-center py-8">
                  <X className="w-12 h-12 mx-auto mb-4 text-red-400" />
                  <p className="text-red-600 font-medium">分析失败</p>
                  <p className="text-sm text-gray-500 mt-1 text-sm">{detailItem.error || '未知错误'}</p>
                </div>
              ) : detailItem.status !== 'success' ? (
                <div className="text-center py-8">
                  <RefreshCw className="w-12 h-12 mx-auto mb-4 text-blue-400 animate-spin" />
                  <p className="text-blue-600 font-medium">正在分析中...</p>
                </div>
              ) : (
                (() => {
                  const profile = parseProfile(detailItem.ai_profile);
                  const stats = parseStats(detailItem.stats_json);
                  return (
                    <>
                      {profile && (
                        <Card>
                          <CardHeader>
                            <CardTitle className="text-base flex items-center gap-2">
                              <User className="w-4 h-4 text-yellow-500" />
                              AI 画像分析
                              {profile.threat_level && (
                                <span
                                  className={`ml-2 px-2 py-0.5 rounded text-xs font-medium ${
                                    threatLevelColors[profile.threat_level] || 'bg-gray-100'
                                  }`}
                                >
                                  威胁等级: {profile.threat_level}
                                </span>
                              )}
                            </CardTitle>
                          </CardHeader>
                          <CardContent className="space-y-4">
                            {profile.summary && (
                              <div>
                                <p className="text-sm font-medium text-gray-700 mb-1">画像摘要</p>
                                <p className="text-sm text-gray-600 bg-blue-50 p-3 rounded-lg">{profile.summary}</p>
                              </div>
                            )}
                            <div className="grid grid-cols-2 gap-4">
                              {profile.attack_purpose && (
                                <div>
                                  <p className="text-xs text-gray-500 mb-1">攻击目的</p>
                                  <p className="text-sm">{profile.attack_purpose}</p>
                                </div>
                              )}
                              {profile.attack_pattern && (
                                <div>
                                  <p className="text-xs text-gray-500 mb-1">攻击模式</p>
                                  <p className="text-sm">{profile.attack_pattern}</p>
                                </div>
                              )}
                              {profile.time_pattern && (
                                <div>
                                  <p className="text-xs text-gray-500 mb-1">时间规律</p>
                                  <p className="text-sm">{profile.time_pattern}</p>
                                </div>
                              )}
                              {profile.evasion_techniques && (
                                <div>
                                  <p className="text-xs text-gray-500 mb-1">规避技术</p>
                                  <p className="text-sm">{profile.evasion_techniques}</p>
                                </div>
                              )}
                              {profile.target_analysis && (
                                <div>
                                  <p className="text-xs text-gray-500 mb-1">目标分析</p>
                                  <p className="text-sm">{profile.target_analysis}</p>
                                </div>
                              )}
                              {profile.likely_tools && (
                                <div>
                                  <p className="text-xs text-gray-500 mb-1">可能工具</p>
                                  <p className="text-sm">{profile.likely_tools}</p>
                                </div>
                              )}
                            </div>
                            {profile.recommended_actions && profile.recommended_actions.length > 0 && (
                              <div>
                                <p className="text-sm font-medium text-gray-700 mb-2">安全加固建议</p>
                                <ul className="space-y-2">
                                  {profile.recommended_actions.map(
                                    (act: { priority: string; action: string }, idx: number) => (
                                      <li key={idx} className="flex items-start gap-2 text-sm">
                                        <span
                                          className={`shrink-0 px-1.5 py-0.5 rounded text-xs font-medium ${
                                            act.priority === 'high'
                                              ? 'bg-red-100 text-red-700'
                                              : act.priority === 'medium'
                                              ? 'bg-yellow-100 text-yellow-700'
                                              : 'bg-gray-100 text-gray-700'
                                          }`}
                                        >
                                          {act.priority}
                                        </span>
                                        <span>{act.action}</span>
                                      </li>
                                    )
                                  )}
                                </ul>
                              </div>
                            )}
                            <div className="flex items-center gap-4 text-xs text-gray-500 pt-2 border-t">
                              {profile.automation_score !== undefined && (
                                <span>自动化程度: {(profile.automation_score * 100).toFixed(0)}%</span>
                              )}
                              {profile.sophistication && <span>技术水平: {profile.sophistication}</span>}
                              {profile.confidence !== undefined && (
                                <span>分析置信度: {(profile.confidence * 100).toFixed(0)}%</span>
                              )}
                            </div>
                          </CardContent>
                        </Card>
                      )}
                      <Card>
                        <CardHeader>
                          <CardTitle className="text-base">统计概览</CardTitle>
                        </CardHeader>
                        <CardContent>
                          <div className="grid grid-cols-5 gap-4 text-center">
                            <div className="bg-gray-50 rounded-lg p-3">
                              <p className="text-2xl font-bold text-gray-900">{detailItem.total_hits}</p>
                              <p className="text-xs text-gray-500">日志数量</p>
                            </div>
                            <div className="bg-red-50 rounded-lg p-3">
                              <p className="text-2xl font-bold text-red-600">{detailItem.blocked_count}</p>
                              <p className="text-xs text-gray-500">已拦截</p>
                            </div>
                            <div className="bg-blue-50 rounded-lg p-3">
                              <p className="text-2xl font-bold text-blue-600">{detailItem.unique_ips}</p>
                              <p className="text-xs text-gray-500">不同IP数</p>
                            </div>
                            <div className="bg-purple-50 rounded-lg p-3">
                              <p className="text-2xl font-bold text-purple-600">{detailItem.unique_rayids}</p>
                              <p className="text-xs text-gray-500">不同指纹数</p>
                            </div>
                            <div className="bg-green-50 rounded-lg p-3">
                              <p className="text-2xl font-bold text-green-600">{detailItem.unique_paths}</p>
                              <p className="text-xs text-gray-500">不同路径数</p>
                            </div>
                          </div>
                        </CardContent>
                      </Card>
                      {stats && (
                        <div className="grid grid-cols-2 gap-4">
                          {stats.attack_type_distribution && stats.attack_type_distribution.length > 0 && (
                            <Card>
                              <CardHeader>
                                <CardTitle className="text-sm">攻击类型分布</CardTitle>
                              </CardHeader>
                              <CardContent>
                                <div className="space-y-2">
                                  {stats.attack_type_distribution.slice(0, 5).map((d: any, i: number) => (
                                    <div key={i} className="flex items-center justify-between text-sm">
                                      <span className="text-gray-600">{d.type || '未知'}</span>
                                      <span className="font-medium">{d.count}</span>
                                    </div>
                                  ))}
                                </div>
                              </CardContent>
                            </Card>
                          )}
                          {stats.ip_distribution && stats.ip_distribution.length > 0 && (
                            <Card>
                              <CardHeader>
                                <CardTitle className="text-sm">IP 分布 (Top 5)</CardTitle>
                              </CardHeader>
                              <CardContent>
                                <div className="space-y-2">
                                  {stats.ip_distribution.slice(0, 5).map((d: any, i: number) => (
                                    <div key={i} className="flex items-center justify-between text-sm">
                                      <span className="font-mono text-gray-600">{d.ip}</span>
                                      <span className="font-medium">{d.count}</span>
                                    </div>
                                  ))}
                                </div>
                              </CardContent>
                            </Card>
                          )}
                          {stats.path_distribution && stats.path_distribution.length > 0 && (
                            <Card>
                              <CardHeader>
                                <CardTitle className="text-sm">路径分布 (Top 5)</CardTitle>
                              </CardHeader>
                              <CardContent>
                                <div className="space-y-2">
                                  {stats.path_distribution.slice(0, 5).map((d: any, i: number) => (
                                    <div key={i} className="flex items-center justify-between text-sm">
                                      <span
                                        className="font-mono text-gray-600 truncate max-w-[180px]"
                                        title={d.path}
                                      >
                                        {d.path}
                                      </span>
                                      <span className="font-medium shrink-0 ml-2">{d.count}</span>
                                    </div>
                                  ))}
                                </div>
                              </CardContent>
                            </Card>
                          )}
                          {stats.hourly_distribution && stats.hourly_distribution.length > 0 && (
                            <Card>
                              <CardHeader>
                                <CardTitle className="text-sm">时间分布</CardTitle>
                              </CardHeader>
                              <CardContent>
                                <div className="space-y-1 max-h-40 overflow-y-auto">
                                  {stats.hourly_distribution.map((d: any, i: number) => (
                                    <div key={i} className="flex items-center justify-between text-xs">
                                      <span className="text-gray-500">{d.hour}</span>
                                      <div className="flex items-center gap-2">
                                        <div className="w-20 h-2 bg-gray-100 rounded-full overflow-hidden">
                                          <div
                                            className="h-full bg-blue-500 rounded-full"
                                            style={{
                                              width: `${Math.min(
                                                100,
                                                (d.count /
                                                  Math.max(...stats.hourly_distribution.map((x: any) => x.count))) *
                                                  100
                                              )}%`,
                                            }}
                                          />
                                        </div>
                                        <span className="font-medium w-8 text-right">{d.count}</span>
                                      </div>
                                    </div>
                                  ))}
                                </div>
                              </CardContent>
                            </Card>
                          )}
                        </div>
                      )}
                      {stats?.samples && stats.samples.length > 0 && (
                        <Card>
                          <CardHeader>
                            <CardTitle className="text-sm">样本请求 ({stats.samples.length} 条)</CardTitle>
                          </CardHeader>
                          <CardContent>
                            <div className="border rounded-lg overflow-hidden max-h-64 overflow-y-auto">
                              <table className="w-full text-xs">
                                <thead className="bg-gray-50 sticky top-0">
                                  <tr>
                                    <th className="px-3 py-2 text-left">时间</th>
                                    <th className="px-3 py-2 text-left">IP</th>
                                    <th className="px-3 py-2 text-left">方法</th>
                                    <th className="px-3 py-2 text-left">路径</th>
                                    <th className="px-3 py-2 text-left">攻击类型</th>
                                    <th className="px-3 py-2 text-left">拦截</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-gray-100">
                                  {stats.samples.map((s: any, i: number) => (
                                    <tr key={i} className="hover:bg-gray-50">
                                      <td className="px-3 py-2 text-gray-500">{formatTime(s.created_at)}</td>
                                      <td className="px-3 py-2 font-mono">{s.source_ip}</td>
                                      <td className="px-3 py-2">{s.request_method}</td>
                                      <td className="px-3 py-2 max-w-[150px] truncate" title={s.request_path}>
                                        {s.request_path}
                                      </td>
                                      <td className="px-3 py-2">{s.attack_type}</td>
                                      <td className="px-3 py-2">
                                        {s.blocked ? (
                                          <span className="text-red-600">是</span>
                                        ) : (
                                          <span className="text-gray-400">否</span>
                                        )}
                                      </td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          </CardContent>
                        </Card>
                      )}
                    </>
                  );
                })()
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
