import { useEffect, useState } from 'react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Card, CardContent } from '../components/ui/card';
import { Input } from '../components/ui/input';
import Loading from '../components/Loading';
import { useDialog } from '../components/ui/dialogProvider';
import { useToast } from '../components/ui/toast';
import { Search, Trash2, ShieldOff, Clock, TrendingUp, TrendingDown, Minus, RotateCcw } from 'lucide-react';

interface TrustUser {
  id: number;
  ray_id: string;
  client_ip: string;
  trust_score: number;
  enhanced_trust_score: number;
  behavior_score: number;
  total_pow_completed: number;
  easy_completed: number;
  medium_completed: number;
  hard_completed: number;
  extreme_completed: number;
  total_normal_requests: number;
  attack_attempts: number;
  last_user_agent: string;
  last_browser_family: string;
  last_os_family: string;
  last_device_type: string;
  updated_at: string;
  created_at: string;
  // 信任有效期（前端计算）
  ttl_seconds?: number;
}

interface TrustStats {
  total_users: number;
  high_trust_users: number;
  medium_trust_users: number;
  low_trust_users: number;
  avg_trust_score: number;
  total_pow_completed: number;
}



interface POWLog {
  id: number;
  created_at: string;
  site_domain: string;
  ray_id: string;
  client_ip: string;
  challenge_level: string;
  completion_time: number;
  original_risk_score: number;
  user_agent: string;
  fingerprint_hash: string;
  subsequent_requests: number;
  triggered_attack: boolean;
}

interface ScoreChange {
  time: string;
  type: string;
  description: string;
  delta: number;
  level: string;
}

export default function HumanTrust() {
  const dialog = useDialog();
  const toast = useToast();
  const [loading, setLoading] = useState(true);
  const [stats, setStats] = useState<TrustStats | null>(null);
  const [retentionDays, setRetentionDays] = useState<number>(30);

  // 列表状态
  const [list, setList] = useState<TrustUser[]>([]);
  const [listLoading, setListLoading] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);
  const [total, setTotal] = useState(0);

  // 筛选状态
  const [filterIP, setFilterIP] = useState('');
  const [filterTrustLevel, setFilterTrustLevel] = useState('');
  const [filterMinScore, setFilterMinScore] = useState('');
  const [filterMaxScore, setFilterMaxScore] = useState('');

  // 详情弹窗
  const [detailUser, setDetailUser] = useState<TrustUser | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [powLogs, setPowLogs] = useState<POWLog[]>([]);
  const [scoreChanges, setScoreChanges] = useState<ScoreChange[]>([]);
  const [detailTab, setDetailTab] = useState<'overview' | 'pow' | 'changes'>('overview');

  // 批量选择
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  useEffect(() => {
    loadStats();
    loadList();
    loadConfig();
  }, []);

  useEffect(() => {
    loadList();
  }, [page, pageSize]);

  const loadStats = async () => {
    try {
      const res = await api.get('/ai/ml-waf/human-trust/stats');
      setStats(res.data || res);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const loadConfig = async () => {
    try {
      const res = await api.get('/ai/ml-waf/db-config');
      const cfg = res.data || res;
      setRetentionDays(cfg.trust_retention_days ?? 30);
    } catch (e) {
      console.error(e);
    }
  };

  const loadList = async () => {
    setListLoading(true);
    try {
      const params = new URLSearchParams({
        page: String(page),
        page_size: String(pageSize),
      });
      if (filterIP) params.append('ip', filterIP);
      if (filterTrustLevel) params.append('trust_level', filterTrustLevel);
      if (filterMinScore) params.append('min_score', filterMinScore);
      if (filterMaxScore) params.append('max_score', filterMaxScore);

      const res = await api.get<any, { data: TrustUser[]; total: number }>(`/ai/ml-waf/human-trust/list?${params}`);
      const users = res.data || [];
      
      // 批量获取 TTL
      const usersWithTTL = await Promise.all(
        users.map(async (user) => {
          try {
            const ttlRes = await api.get<any, any>(`/ai/ml-waf/human-trust/${user.id}/ttl`);
            return { ...user, ttl_seconds: ttlRes.ttl_seconds ?? -1 };
          } catch {
            return { ...user, ttl_seconds: -1 };
          }
        })
      );
      
      setList(usersWithTTL);
      setTotal(res.total || 0);
      setSelectedIds(new Set());
    } catch (e) {
      console.error(e);
      setList([]);
    } finally {
      setListLoading(false);
    }
  };

  const handleSearch = () => {
    setPage(1);
    loadList();
  };

  const handleReset = () => {
    setFilterIP('');
    setFilterTrustLevel('');
    setFilterMinScore('');
    setFilterMaxScore('');
    setPage(1);
    setTimeout(() => loadList(), 0);
  };

  const loadDetail = async (user: TrustUser) => {
    setDetailUser(user);
    setDetailLoading(true);
    setDetailTab('overview');
    setPowLogs([]);
    setScoreChanges([]);
    try {
      const res = await api.get<any, any>(`/ai/ml-waf/human-trust/${user.id}`);
      const data = res.data || res;
      if (data.trust) {
        setDetailUser(data.trust);
      }
      setPowLogs(data.pow_logs || []);
      setScoreChanges(data.score_changes || []);
    } catch (e) {
      console.error(e);
    } finally {
      setDetailLoading(false);
    }
  };

  const deleteUser = async (id: number) => {
    if (await dialog.confirm({ title: '删除确认', message: '确定要删除这条信任记录吗？删除后该用户将重新开始积累信任分数。' })) {
      try {
        await api.delete(`/ai/ml-waf/human-trust/${id}`);
        loadList();
        loadStats();
        if (detailUser?.id === id) setDetailUser(null);
      } catch (e: any) {
        toast.error(e?.response?.data?.error || '删除失败');
      }
    }
  };

  const batchDelete = async () => {
    if (selectedIds.size === 0) return;
    if (await dialog.confirm({ title: '批量删除', message: `确定要删除选中的 ${selectedIds.size} 条记录吗？` })) {
      try {
        await api.post('/ai/ml-waf/human-trust/batch-delete', { ids: Array.from(selectedIds) });
        loadList();
        loadStats();
        setSelectedIds(new Set());
      } catch (e: any) {
        toast.error(e?.response?.data?.error || '删除失败');
      }
    }
  };

  const resetTrustScore = async (id: number) => {
    if (await dialog.confirm({ title: '重置信任分', message: '确定要将此用户的信任分重置为50吗？' })) {
      try {
        await api.post(`/ai/ml-waf/human-trust/${id}/reset`);
        loadList();
        loadStats();
        if (detailUser?.id === id) {
          setDetailUser({ ...detailUser, trust_score: 50, enhanced_trust_score: 50 });
        }
      } catch (e: any) {
        toast.error(e?.response?.data?.error || '重置失败');
      }
    }
  };

  const revokePOWTrust = async (id: number) => {
    if (await dialog.confirm({ 
      title: '吊销 POW 信任', 
      message: '确定要吊销此用户的 POW 信任吗？该用户下次访问将需要重新完成 POW 挑战验证。' 
    })) {
      try {
        await api.post(`/ai/ml-waf/human-trust/${id}/revoke`);
        toast.success('已吊销 POW 信任');
        loadList();
      } catch (e: any) {
        toast.error(e?.response?.data?.error || '吊销失败');
      }
    }
  };

  const batchRevokePOWTrust = async () => {
    if (selectedIds.size === 0) return;
    if (await dialog.confirm({ 
      title: '批量吊销 POW 信任', 
      message: `确定要吊销选中的 ${selectedIds.size} 个用户的 POW 信任吗？` 
    })) {
      try {
        await api.post('/ai/ml-waf/human-trust/batch-revoke', { ids: Array.from(selectedIds) });
        toast.success(`已吊销 ${selectedIds.size} 个用户的 POW 信任`);
        loadList();
        setSelectedIds(new Set());
      } catch (e: any) {
        toast.error(e?.response?.data?.error || '吊销失败');
      }
    }
  };

  const formatTTL = (seconds: number | undefined) => {
    if (seconds === undefined || seconds < 0) {
      return { text: '已过期', color: 'text-gray-400' };
    }
    if (seconds === 0) {
      return { text: '即将过期', color: 'text-red-500' };
    }
    const minutes = Math.floor(seconds / 60);
    const hours = Math.floor(minutes / 60);
    if (hours > 0) {
      return { text: `${hours}小时${minutes % 60}分`, color: 'text-green-600' };
    }
    if (minutes > 10) {
      return { text: `${minutes}分钟`, color: 'text-green-600' };
    }
    if (minutes > 0) {
      return { text: `${minutes}分钟`, color: 'text-yellow-600' };
    }
    return { text: `${seconds}秒`, color: 'text-orange-500' };
  };

  const getTrustLevelStyle = (score: number) => {
    if (score >= 80) return 'bg-green-100 text-green-700';
    if (score >= 50) return 'bg-yellow-100 text-yellow-700';
    return 'bg-red-100 text-red-700';
  };

  const getTrustLevelLabel = (score: number) => {
    if (score >= 80) return '高信任';
    if (score >= 50) return '中信任';
    return '低信任';
  };

  if (loading) return <Loading />;

  return (
    <div className="space-y-6 animate-fade-in">
      <div>
        <h1 className="text-2xl font-semibold text-gray-900">人类信任学习</h1>
        <p className="text-gray-500 text-sm mt-1">
          基于 POW 挑战完成情况学习和识别真实用户
          {retentionDays > 0 && (
            <span className="ml-2 text-orange-600">
              · 不活跃超过 {retentionDays} 天的记录将被自动清理
            </span>
          )}
        </p>
      </div>

      {/* 统计卡片 */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-4">
        <Card>
          <CardContent className="pt-4 pb-3">
            <div className="text-xs text-gray-500 mb-1">已学习用户</div>
            <div className="text-2xl font-bold">{stats?.total_users || 0}</div>
          </CardContent>
        </Card>
        <Card className="border-green-200 bg-green-50">
          <CardContent className="pt-4 pb-3">
            <div className="text-xs text-green-700 mb-1">高信任</div>
            <div className="text-2xl font-bold text-green-700">{stats?.high_trust_users || 0}</div>
            <div className="text-[10px] text-green-600">≥80分</div>
          </CardContent>
        </Card>
        <Card className="border-yellow-200 bg-yellow-50">
          <CardContent className="pt-4 pb-3">
            <div className="text-xs text-yellow-700 mb-1">中信任</div>
            <div className="text-2xl font-bold text-yellow-700">{stats?.medium_trust_users || 0}</div>
            <div className="text-[10px] text-yellow-600">50-79分</div>
          </CardContent>
        </Card>
        <Card className="border-red-200 bg-red-50">
          <CardContent className="pt-4 pb-3">
            <div className="text-xs text-red-700 mb-1">低信任</div>
            <div className="text-2xl font-bold text-red-700">{stats?.low_trust_users || 0}</div>
            <div className="text-[10px] text-red-600">&lt;50分</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 pb-3">
            <div className="text-xs text-gray-500 mb-1">平均信任分</div>
            <div className="text-2xl font-bold">{(stats?.avg_trust_score || 50).toFixed(1)}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 pb-3">
            <div className="text-xs text-gray-500 mb-1">POW完成总数</div>
            <div className="text-2xl font-bold">{stats?.total_pow_completed || 0}</div>
          </CardContent>
        </Card>
      </div>

      {/* 搜索筛选 */}
      <Card>
        <CardContent className="pt-4">
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <div>
              <label className="block text-xs text-gray-500 mb-1">IP地址</label>
              <Input
                value={filterIP}
                onChange={(e) => setFilterIP(e.target.value)}
                placeholder="搜索IP"
                className="h-8 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">信任等级</label>
              <select
                value={filterTrustLevel}
                onChange={(e) => setFilterTrustLevel(e.target.value)}
                className="h-8 w-full text-sm border rounded px-2"
              >
                <option value="">全部</option>
                <option value="high">高信任 (≥80)</option>
                <option value="medium">中信任 (50-79)</option>
                <option value="low">低信任 (&lt;50)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">最低分数</label>
              <Input
                type="number"
                value={filterMinScore}
                onChange={(e) => setFilterMinScore(e.target.value)}
                placeholder="0"
                className="h-8 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs text-gray-500 mb-1">最高分数</label>
              <Input
                type="number"
                value={filterMaxScore}
                onChange={(e) => setFilterMaxScore(e.target.value)}
                placeholder="100"
                className="h-8 text-sm"
              />
            </div>
            <div className="flex items-end gap-2">
              <Button size="sm" onClick={handleSearch} className="h-8">
                <Search className="w-3.5 h-3.5 mr-1" />
                搜索
              </Button>
              <Button size="sm" variant="outline" onClick={handleReset} className="h-8">
                重置
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* 批量操作栏 */}
      {selectedIds.size > 0 && (
        <div className="flex items-center gap-3 p-3 bg-blue-50 border border-blue-200 rounded-lg">
          <span className="text-sm text-blue-700">已选择 {selectedIds.size} 条记录</span>
          <Button size="sm" variant="outline" onClick={batchRevokePOWTrust} className="text-purple-600 border-purple-300 hover:bg-purple-50">
            <RotateCcw className="w-3.5 h-3.5 mr-1" />
            批量吊销POW
          </Button>
          <Button size="sm" variant="outline" onClick={batchDelete} className="text-red-600 border-red-300 hover:bg-red-50">
            <Trash2 className="w-3.5 h-3.5 mr-1" />
            批量删除
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())} className="ml-auto text-gray-500">
            取消选择
          </Button>
        </div>
      )}

      {/* 用户列表 */}
      <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
          <table className="w-full text-xs">
            <thead className="bg-gray-50 border-b border-gray-200 sticky top-0 z-10">
              <tr>
                <th className="px-2 py-2 text-left">
                  <input
                    type="checkbox"
                    checked={list.length > 0 && selectedIds.size === list.length}
                    onChange={(e) => {
                      if (e.target.checked) {
                        setSelectedIds(new Set(list.map((u) => u.id)));
                      } else {
                        setSelectedIds(new Set());
                      }
                    }}
                    className="rounded w-3.5 h-3.5"
                  />
                </th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">IP / 指纹</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">信任分</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">POW完成</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">难度分布</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">正常请求</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">攻击尝试</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">设备</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">信任有效期</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">最后活动</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {listLoading ? (
                <tr>
                  <td className="px-2 py-8 text-center" colSpan={10}>
                    <Loading size="sm" />
                  </td>
                </tr>
              ) : list.length === 0 ? (
                <tr>
                  <td className="px-2 py-8 text-center text-gray-500" colSpan={10}>
                    暂无数据
                  </td>
                </tr>
              ) : (
                list.map((user) => (
                  <tr key={user.id} className={`hover:bg-gray-50 transition-colors ${selectedIds.has(user.id) ? 'bg-blue-50' : ''}`}>
                    <td className="px-2 py-1.5">
                      <input
                        type="checkbox"
                        checked={selectedIds.has(user.id)}
                        onChange={(e) => {
                          const newSet = new Set(selectedIds);
                          if (e.target.checked) {
                            newSet.add(user.id);
                          } else {
                            newSet.delete(user.id);
                          }
                          setSelectedIds(newSet);
                        }}
                        className="rounded w-3.5 h-3.5"
                      />
                    </td>
                    <td className="px-2 py-1.5">
                      <div className="font-mono text-gray-900">{user.client_ip}</div>
                      <div className="text-gray-400 text-[10px]" title={user.ray_id}>
                        RayID: {user.ray_id.substring(0, 12)}...
                      </div>
                    </td>
                    <td className="px-2 py-1.5">
                      <span className={`inline-block px-1.5 py-0.5 rounded text-xs font-medium ${getTrustLevelStyle(user.trust_score)}`}>
                        {user.trust_score.toFixed(0)}
                      </span>
                    </td>
                    <td className="px-2 py-1.5 font-mono">{user.total_pow_completed}</td>
                    <td className="px-2 py-1.5">
                      <div className="flex gap-0.5">
                        <span className="bg-green-100 text-green-800 px-1 rounded text-[10px]" title="简单">{user.easy_completed}</span>
                        <span className="bg-yellow-100 text-yellow-800 px-1 rounded text-[10px]" title="中等">{user.medium_completed}</span>
                        <span className="bg-orange-100 text-orange-800 px-1 rounded text-[10px]" title="困难">{user.hard_completed}</span>
                        <span className="bg-red-100 text-red-800 px-1 rounded text-[10px]" title="终极">{user.extreme_completed}</span>
                      </div>
                    </td>
                    <td className="px-2 py-1.5 text-gray-600">{user.total_normal_requests}</td>
                    <td className="px-2 py-1.5">
                      {user.attack_attempts > 0 ? (
                        <span className="text-red-600 font-medium">{user.attack_attempts}</span>
                      ) : (
                        <span className="text-gray-400">0</span>
                      )}
                    </td>
                    <td className="px-2 py-1.5 text-gray-600">
                      <div className="text-[10px]">
                        {user.last_browser_family || '-'} / {user.last_os_family || '-'}
                      </div>
                    </td>
                    <td className="px-2 py-1.5">
                      {(() => {
                        const ttl = formatTTL(user.ttl_seconds);
                        return (
                          <span className={`text-xs font-medium ${ttl.color}`}>
                            {ttl.text}
                          </span>
                        );
                      })()}
                    </td>
                    <td className="px-2 py-1.5 text-gray-500 whitespace-nowrap">
                      {new Date(user.updated_at).toLocaleString()}
                    </td>
                    <td className="px-2 py-1.5">
                      <div className="flex gap-1">
                        <button onClick={() => loadDetail(user)} className="text-blue-600 hover:underline">
                          详情
                        </button>
                        <span className="text-gray-300">|</span>
                        <button onClick={() => revokePOWTrust(user.id)} className="text-purple-600 hover:underline" title="吊销POW信任，强制重新验证">
                          吊销
                        </button>
                        <span className="text-gray-300">|</span>
                        <button onClick={() => resetTrustScore(user.id)} className="text-orange-600 hover:underline">
                          重置
                        </button>
                        <span className="text-gray-300">|</span>
                        <button onClick={() => deleteUser(user.id)} className="text-red-600 hover:underline">
                          删除
                        </button>
                      </div>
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

      {/* 详情弹窗 */}
      {detailUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50" onClick={() => setDetailUser(null)}>
          <div className="bg-white rounded-xl shadow-2xl w-full max-w-3xl max-h-[90vh] overflow-hidden" onClick={(e) => e.stopPropagation()}>
            <div className="px-6 py-4 border-b flex items-center justify-between bg-gray-50">
              <div className="flex items-center gap-3">
                <span className="text-lg font-semibold">用户信任详情</span>
                <span className={`px-2 py-0.5 rounded text-xs font-medium ${getTrustLevelStyle(detailUser.trust_score)}`}>
                  {getTrustLevelLabel(detailUser.trust_score)}
                </span>
              </div>
              <button onClick={() => setDetailUser(null)} className="text-gray-400 hover:text-gray-600">✕</button>
            </div>

            {/* Tab 切换 */}
            <div className="flex border-b bg-gray-50">
              <button
                onClick={() => setDetailTab('overview')}
                className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${
                  detailTab === 'overview' ? 'border-blue-500 text-blue-600' : 'border-transparent text-gray-500 hover:text-gray-700'
                }`}
              >
                概览
              </button>
              <button
                onClick={() => setDetailTab('pow')}
                className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${
                  detailTab === 'pow' ? 'border-blue-500 text-blue-600' : 'border-transparent text-gray-500 hover:text-gray-700'
                }`}
              >
                POW挑战记录 ({powLogs.length})
              </button>
              <button
                onClick={() => setDetailTab('changes')}
                className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${
                  detailTab === 'changes' ? 'border-blue-500 text-blue-600' : 'border-transparent text-gray-500 hover:text-gray-700'
                }`}
              >
                分数变更 ({scoreChanges.length})
              </button>
            </div>

            <div className="p-6 overflow-y-auto max-h-[calc(90vh-140px)]">
              {detailLoading ? (
                <div className="py-12 text-center">
                  <Loading size="sm" />
                </div>
              ) : (
                <>
                  {/* 概览 Tab */}
                  {detailTab === 'overview' && (
                    <div className="space-y-6">
                      {/* 基本信息 */}
                      <div className="grid grid-cols-2 gap-4">
                        <div>
                          <div className="text-xs text-gray-500 mb-1">IP地址</div>
                          <div className="text-sm font-mono">{detailUser.client_ip}</div>
                        </div>
                        <div>
                          <div className="text-xs text-gray-500 mb-1">Ray ID</div>
                          <div className="text-sm font-mono text-gray-600" title={detailUser.ray_id}>
                            {detailUser.ray_id}
                          </div>
                        </div>
                        <div>
                          <div className="text-xs text-gray-500 mb-1">首次记录</div>
                          <div className="text-sm">{new Date(detailUser.created_at).toLocaleString()}</div>
                        </div>
                        <div>
                          <div className="text-xs text-gray-500 mb-1">最后活动</div>
                          <div className="text-sm">{new Date(detailUser.updated_at).toLocaleString()}</div>
                        </div>
                      </div>

                      {/* 信任分数 */}
                      <div className="border-t pt-4">
                        <div className="text-sm font-semibold mb-3">信任评分</div>
                        <div className="grid grid-cols-2 gap-4">
                          <div className="p-3 bg-gray-50 rounded">
                            <div className="text-xs text-gray-500 mb-1">基础信任分</div>
                            <div className="text-2xl font-bold">{detailUser.trust_score.toFixed(1)}</div>
                          </div>
                          <div className="p-3 bg-blue-50 rounded">
                            <div className="text-xs text-blue-600 mb-1">增强信任分</div>
                            <div className="text-2xl font-bold text-blue-700">{detailUser.enhanced_trust_score.toFixed(1)}</div>
                          </div>
                        </div>
                      </div>

                      {/* POW统计 */}
                      <div className="border-t pt-4">
                        <div className="text-sm font-semibold mb-3">POW挑战统计</div>
                        <div className="grid grid-cols-5 gap-3">
                          <div className="text-center p-2 bg-gray-50 rounded">
                            <div className="text-xl font-bold">{detailUser.total_pow_completed}</div>
                            <div className="text-[10px] text-gray-500">总完成</div>
                          </div>
                          <div className="text-center p-2 bg-green-50 rounded">
                            <div className="text-xl font-bold text-green-700">{detailUser.easy_completed}</div>
                            <div className="text-[10px] text-green-600">简单 +1分</div>
                          </div>
                          <div className="text-center p-2 bg-yellow-50 rounded">
                            <div className="text-xl font-bold text-yellow-700">{detailUser.medium_completed}</div>
                            <div className="text-[10px] text-yellow-600">中等 +3分</div>
                          </div>
                          <div className="text-center p-2 bg-orange-50 rounded">
                            <div className="text-xl font-bold text-orange-700">{detailUser.hard_completed}</div>
                            <div className="text-[10px] text-orange-600">困难 +5分</div>
                          </div>
                          <div className="text-center p-2 bg-red-50 rounded">
                            <div className="text-xl font-bold text-red-700">{detailUser.extreme_completed}</div>
                            <div className="text-[10px] text-red-600">终极 +8分</div>
                          </div>
                        </div>
                      </div>

                      {/* 行为统计 */}
                      <div className="border-t pt-4">
                        <div className="text-sm font-semibold mb-3">行为统计</div>
                        <div className="grid grid-cols-2 gap-4">
                          <div className="p-3 bg-green-50 rounded flex items-center justify-between">
                            <div>
                              <span className="text-sm text-green-700">正常请求数</span>
                              <div className="text-[10px] text-green-600">每100次 +1分</div>
                            </div>
                            <span className="text-lg font-bold text-green-700">{detailUser.total_normal_requests}</span>
                          </div>
                          <div className="p-3 bg-red-50 rounded flex items-center justify-between">
                            <div>
                              <span className="text-sm text-red-700">攻击尝试数</span>
                              <div className="text-[10px] text-red-600">每次 -5分</div>
                            </div>
                            <span className="text-lg font-bold text-red-700">{detailUser.attack_attempts}</span>
                          </div>
                        </div>
                      </div>

                      {/* 设备信息 */}
                      <div className="border-t pt-4">
                        <div className="text-sm font-semibold mb-3">设备信息</div>
                        <div className="grid grid-cols-3 gap-4 text-sm">
                          <div>
                            <div className="text-xs text-gray-500 mb-1">浏览器</div>
                            <div>{detailUser.last_browser_family || '-'}</div>
                          </div>
                          <div>
                            <div className="text-xs text-gray-500 mb-1">操作系统</div>
                            <div>{detailUser.last_os_family || '-'}</div>
                          </div>
                          <div>
                            <div className="text-xs text-gray-500 mb-1">设备类型</div>
                            <div>{detailUser.last_device_type || '-'}</div>
                          </div>
                        </div>
                        {detailUser.last_user_agent && (
                          <div className="mt-3">
                            <div className="text-xs text-gray-500 mb-1">User-Agent</div>
                            <div className="text-xs font-mono bg-gray-50 p-2 rounded break-all">{detailUser.last_user_agent}</div>
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* POW挑战记录 Tab */}
                  {detailTab === 'pow' && (
                    <div className="space-y-4">
                      {powLogs.length === 0 ? (
                        <div className="py-8 text-center text-gray-500">暂无POW挑战记录</div>
                      ) : (
                        <div className="border rounded-lg overflow-hidden">
                          <table className="w-full text-xs">
                            <thead className="bg-gray-50 border-b">
                              <tr>
                                <th className="px-3 py-2 text-left font-medium text-gray-600">时间</th>
                                <th className="px-3 py-2 text-left font-medium text-gray-600">难度</th>
                                <th className="px-3 py-2 text-left font-medium text-gray-600">耗时</th>
                                <th className="px-3 py-2 text-left font-medium text-gray-600">风险分</th>
                                <th className="px-3 py-2 text-left font-medium text-gray-600">站点</th>
                                <th className="px-3 py-2 text-left font-medium text-gray-600">后续请求</th>
                                <th className="px-3 py-2 text-left font-medium text-gray-600">触发攻击</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-gray-100">
                              {powLogs.map((log) => (
                                <tr key={log.id} className="hover:bg-gray-50">
                                  <td className="px-3 py-2 whitespace-nowrap">{new Date(log.created_at).toLocaleString()}</td>
                                  <td className="px-3 py-2">
                                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                                      log.challenge_level === 'easy' ? 'bg-green-100 text-green-700' :
                                      log.challenge_level === 'medium' ? 'bg-yellow-100 text-yellow-700' :
                                      log.challenge_level === 'hard' ? 'bg-orange-100 text-orange-700' :
                                      'bg-red-100 text-red-700'
                                    }`}>
                                      {log.challenge_level === 'easy' ? '简单' :
                                       log.challenge_level === 'medium' ? '中等' :
                                       log.challenge_level === 'hard' ? '困难' : '终极'}
                                    </span>
                                  </td>
                                  <td className="px-3 py-2 font-mono">{log.completion_time > 0 ? `${log.completion_time}ms` : '-'}</td>
                                  <td className="px-3 py-2 font-mono">{log.original_risk_score.toFixed(0)}</td>
                                  <td className="px-3 py-2 text-gray-600">{log.site_domain || '-'}</td>
                                  <td className="px-3 py-2 font-mono">{log.subsequent_requests}</td>
                                  <td className="px-3 py-2">
                                    {log.triggered_attack ? (
                                      <span className="text-red-600 font-medium">是</span>
                                    ) : (
                                      <span className="text-gray-400">否</span>
                                    )}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  )}

                  {/* 分数变更 Tab */}
                  {detailTab === 'changes' && (
                    <div className="space-y-4">
                      {scoreChanges.length === 0 ? (
                        <div className="py-8 text-center text-gray-500">暂无分数变更记录</div>
                      ) : (
                        <div className="space-y-2">
                          {scoreChanges.map((change, idx) => (
                            <div key={idx} className={`flex items-center gap-3 p-3 rounded-lg border ${
                              change.delta > 0 ? 'bg-green-50 border-green-200' :
                              change.delta < 0 ? 'bg-red-50 border-red-200' :
                              'bg-gray-50 border-gray-200'
                            }`}>
                              <div className={`w-8 h-8 rounded-full flex items-center justify-center ${
                                change.delta > 0 ? 'bg-green-100' :
                                change.delta < 0 ? 'bg-red-100' :
                                'bg-gray-100'
                              }`}>
                                {change.delta > 0 ? (
                                  <TrendingUp className="w-4 h-4 text-green-600" />
                                ) : change.delta < 0 ? (
                                  <TrendingDown className="w-4 h-4 text-red-600" />
                                ) : (
                                  <Minus className="w-4 h-4 text-gray-600" />
                                )}
                              </div>
                              <div className="flex-1">
                                <div className="flex items-center gap-2">
                                  <span className={`text-sm font-medium ${
                                    change.type === 'pow_complete' ? 'text-blue-700' :
                                    change.type === 'attack_attempt' ? 'text-red-700' :
                                    'text-green-700'
                                  }`}>
                                    {change.type === 'pow_complete' ? 'POW完成' :
                                     change.type === 'attack_attempt' ? '攻击尝试' :
                                     '正常请求'}
                                  </span>
                                  {change.level && (
                                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                                      change.level === 'easy' ? 'bg-green-100 text-green-700' :
                                      change.level === 'medium' ? 'bg-yellow-100 text-yellow-700' :
                                      change.level === 'hard' ? 'bg-orange-100 text-orange-700' :
                                      'bg-red-100 text-red-700'
                                    }`}>
                                      {change.level === 'easy' ? '简单' :
                                       change.level === 'medium' ? '中等' :
                                       change.level === 'hard' ? '困难' : '终极'}
                                    </span>
                                  )}
                                </div>
                                <div className="text-xs text-gray-600 mt-0.5">{change.description}</div>
                              </div>
                              <div className="flex items-center gap-2">
                                <span className="text-xs text-gray-500">
                                  <Clock className="w-3 h-3 inline mr-1" />
                                  {new Date(change.time).toLocaleString()}
                                </span>
                                <span className={`text-sm font-bold ${
                                  change.delta > 0 ? 'text-green-600' :
                                  change.delta < 0 ? 'text-red-600' :
                                  'text-gray-600'
                                }`}>
                                  {change.delta > 0 ? '+' : ''}{change.delta.toFixed(1)}
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </>
              )}
            </div>

            {/* 操作按钮 */}
            <div className="px-6 py-4 border-t bg-gray-50 flex gap-2">
              <Button variant="outline" onClick={() => revokePOWTrust(detailUser.id)} className="text-purple-600 hover:bg-purple-50">
                <RotateCcw className="w-4 h-4 mr-1" />
                吊销POW信任
              </Button>
              <Button variant="outline" onClick={() => resetTrustScore(detailUser.id)}>
                <ShieldOff className="w-4 h-4 mr-1" />
                重置信任分
              </Button>
              <Button variant="outline" className="text-red-600 hover:bg-red-50" onClick={() => deleteUser(detailUser.id)}>
                <Trash2 className="w-4 h-4 mr-1" />
                删除记录
              </Button>
              <Button variant="outline" className="ml-auto" onClick={() => setDetailUser(null)}>
                关闭
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
