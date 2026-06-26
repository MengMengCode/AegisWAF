import { useState, useEffect } from 'react';
import { Eye, ChevronLeft, ChevronRight, Search, X, Zap, CheckSquare, Square } from 'lucide-react';
import { useDialog } from '../components/ui/dialogProvider';
import { useToast } from '../components/ui/toast';
import api from '../api';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { getCountryFlag, getCountryName } from '../lib/countryFlag';
import { getAttackTypeLabel } from '../lib/attackType';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';

interface Log {
  id: number;
  created_at: string;
  ray_id: string;
  site_id: number;
  site_domain: string;
  source_ip: string;
  source_country: string;
  request_method: string;
  request_path: string;
  request_query: string;
  request_body: string;
  fingerprint?: string;
  request_headers: string;
  user_agent: string;
  attack_type: string;
  risk_level: 'low' | 'medium' | 'high';
  blocked: boolean;
  matched_pattern: string;
  ai_analysis: string;
  response_code: number;
}

interface LogsResponse {
  data: Log[];
  total: number;
}

interface Filters {
  risk_level: string;
  blocked: string;
  match_mode: 'contains' | 'exact' | 'prefix' | 'suffix';
  start_time: string;
  end_time: string;
  ray_id: string;
  source_ip: string;
  site_domain: string;
  request_method: string;
  request_path: string;
  attack_type: string;
  matched_pattern: string;
  user_agent: string;
}

export default function AttackLogs() {
  const dialog = useDialog();
  const toast = useToast();
  const [logs, setLogs] = useState<Log[]>([]);
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [creatingProfile, setCreatingProfile] = useState(false);
  const [selectedLog, setSelectedLog] = useState<Log | null>(null);
  const [filters, setFilters] = useState<Filters>({
    risk_level: '',
    blocked: '',
    match_mode: 'contains',
    start_time: '',
    end_time: '',
    ray_id: '',
    source_ip: '',
    site_domain: '',
    request_method: '',
    request_path: '',
    attack_type: '',
    matched_pattern: '',
    user_agent: '',
  });
  const [showSearchModal, setShowSearchModal] = useState(false);
  const [searchForm, setSearchForm] = useState<Filters>({
    risk_level: '',
    blocked: '',
    match_mode: 'contains',
    start_time: '',
    end_time: '',
    ray_id: '',
    source_ip: '',
    site_domain: '',
    request_method: '',
    request_path: '',
    attack_type: '',
    matched_pattern: '',
    user_agent: '',
  });
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [total, setTotal] = useState(0);
  const [jumpToPage, setJumpToPage] = useState('');

  useEffect(() => {
    loadLogs();
  }, [page, pageSize, filters]);

  // 10秒自动静默刷新（不触发loading状态，避免表格闪烁）
  useEffect(() => {
    const silentRefresh = async () => {
      try {
        const params = new URLSearchParams({
          page: page.toString(),
          page_size: pageSize.toString(),
        });
        if (filters.risk_level) params.append('risk_level', filters.risk_level);
        if (filters.blocked) params.append('blocked', filters.blocked);
        if (filters.match_mode) params.append('match_mode', filters.match_mode);
        if (filters.start_time) params.append('start_time', filters.start_time);
        if (filters.end_time) params.append('end_time', filters.end_time);
        if (filters.ray_id) params.append('ray_id', filters.ray_id);
        if (filters.source_ip) params.append('source_ip', filters.source_ip);
        if (filters.site_domain) params.append('site_domain', filters.site_domain);
        if (filters.request_method) params.append('request_method', filters.request_method);
        if (filters.request_path) params.append('request_path', filters.request_path);
        if (filters.attack_type) params.append('attack_type', filters.attack_type);
        if (filters.matched_pattern) params.append('matched_pattern', filters.matched_pattern);
        if (filters.user_agent) params.append('user_agent', filters.user_agent);
        
        const response = await api.get<any, LogsResponse>(`/logs?${params}`);
        setLogs(Array.isArray(response?.data) ? response.data : []);
        setTotal(response?.total || 0);
      } catch {
        // 静默失败
      }
    };
    const id = window.setInterval(silentRefresh, 10_000);
    return () => window.clearInterval(id);
  }, [page, pageSize, filters]);

  useEffect(() => {
    // no-op (reserved)
  }, [selectedLog]);

  const safeDecodeURIComponent = (value: string) => {
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  };

  const loadLogs = async () => {
    try {
      const params = new URLSearchParams({
        page: page.toString(),
        page_size: pageSize.toString(),
      });
      if (filters.risk_level) params.append('risk_level', filters.risk_level);
      if (filters.blocked) params.append('blocked', filters.blocked);
      if (filters.match_mode) params.append('match_mode', filters.match_mode);
      if (filters.start_time) params.append('start_time', filters.start_time);
      if (filters.end_time) params.append('end_time', filters.end_time);
      if (filters.ray_id) params.append('ray_id', filters.ray_id);
      if (filters.source_ip) params.append('source_ip', filters.source_ip);
      if (filters.site_domain) params.append('site_domain', filters.site_domain);
      if (filters.request_method) params.append('request_method', filters.request_method);
      if (filters.request_path) params.append('request_path', filters.request_path);
      if (filters.attack_type) params.append('attack_type', filters.attack_type);
      if (filters.matched_pattern) params.append('matched_pattern', filters.matched_pattern);
      if (filters.user_agent) params.append('user_agent', filters.user_agent);
      
      const response = await api.get<any, LogsResponse>(`/logs?${params}`);
      setLogs(Array.isArray(response?.data) ? response.data : []);
      setTotal(response?.total || 0);
    } catch (error) {
      console.error('加载日志失败:', error);
    }
  };

  const openSearch = () => {
    setSearchForm(filters);
    setShowSearchModal(true);
  };

  const applySearch = () => {
    const next: Filters = {
      risk_level: searchForm.risk_level,
      blocked: searchForm.blocked,
      match_mode: searchForm.match_mode,
      start_time: searchForm.start_time,
      end_time: searchForm.end_time,
      ray_id: searchForm.ray_id.trim(),
      source_ip: searchForm.source_ip.trim(),
      site_domain: searchForm.site_domain.trim(),
      request_method: searchForm.request_method.trim(),
      request_path: searchForm.request_path.trim(),
      attack_type: searchForm.attack_type.trim(),
      matched_pattern: searchForm.matched_pattern.trim(),
      user_agent: searchForm.user_agent.trim(),
    };
    setFilters(next);
    setPage(1);
    setShowSearchModal(false);
  };

  const clearSearch = () => {
    const next: Filters = {
      risk_level: '',
      blocked: '',
      match_mode: 'contains',
      start_time: '',
      end_time: '',
      ray_id: '',
      source_ip: '',
      site_domain: '',
      request_method: '',
      request_path: '',
      attack_type: '',
      matched_pattern: '',
      user_agent: '',
    };
    setSearchForm(next);
    setFilters(next);
    setPage(1);
    setShowSearchModal(false);
  };

  const activeFilterText = () => {
    const parts: string[] = [];
    if (filters.risk_level) parts.push(`风险=${filters.risk_level}`);
    if (filters.blocked) parts.push(`状态=${filters.blocked === 'true' ? '已拦截' : '放行'}`);
    if (filters.start_time) parts.push(`开始=${filters.start_time}`);
    if (filters.end_time) parts.push(`结束=${filters.end_time}`);
    if (filters.match_mode) {
      const mm: Record<string, string> = { contains: '包含', exact: '精确', prefix: '前缀', suffix: '后缀' };
      parts.push(`匹配=${mm[filters.match_mode] || filters.match_mode}`);
    }
    const fieldPairs: Array<[string, string]> = [
      ['RayID', filters.ray_id],
      ['来源IP', filters.source_ip],
      ['站点', filters.site_domain],
      ['方法', filters.request_method],
      ['路径', filters.request_path],
      ['攻击类型', filters.attack_type],
      ['匹配规则', filters.matched_pattern],
      ['UA', filters.user_agent],
    ];
    for (const [label, value] of fieldPairs) {
      if (value) parts.push(`${label}~${value}`);
    }
    return parts.length ? parts.join('，') : '无';
  };

  const getRiskBadge = (level: string) => {
    const styles: Record<string, string> = {
      low: 'bg-blue-100 text-blue-700',
      medium: 'bg-orange-100 text-orange-700',
      high: 'bg-red-100 text-red-700',
      // 兼容旧数据
      critical: 'bg-red-100 text-red-700',
    };
    const labels: Record<string, string> = {
      low: '低危',
      medium: '中危',
      high: '高危',
      critical: '高危',
    };
    return <span className={`px-2 py-1 rounded text-xs font-medium ${styles[level] || 'bg-gray-100 text-gray-700'}`}>{labels[level] || level}</span>;
  };

  // 勾选功能
  const toggleSelect = (id: number) => {
    setSelectedIds(prev => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const toggleSelectAll = () => {
    if (selectedIds.size === logs.length && logs.length > 0) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(logs.map(l => l.id)));
    }
  };

  const createProfile = async () => {
    if (selectedIds.size === 0) {
      toast.warning('请先勾选要分析的攻击日志');
      return;
    }
    const ok = await dialog.confirm({
      title: '生成画像',
      message: `确定要对选中的 ${selectedIds.size} 条攻击日志生成AI画像吗？`
    });
    if (!ok) return;

    setCreatingProfile(true);
    try {
      await api.post('/attacker-profiles/from-logs', {
        log_ids: Array.from(selectedIds)
      });
      toast.success('画像任务已创建，请前往「AI攻击者画像」页面查看结果');
      setSelectedIds(new Set());
    } catch (e: any) {
      console.error(e);
      toast.error(e?.response?.data?.error || '创建画像任务失败');
    } finally {
      setCreatingProfile(false);
    }
  };

  const totalPages = Math.ceil(total / pageSize);

  const formatYMDHMS = (v: string) => {
    const d = new Date(v);
    if (Number.isNaN(d.getTime())) return v || '-';
    const yyyy = d.getFullYear();
    const m = d.getMonth() + 1;
    const dd = d.getDate();
    const hh = String(d.getHours()).padStart(2, '0');
    const mi = String(d.getMinutes()).padStart(2, '0');
    const ss = String(d.getSeconds()).padStart(2, '0');
    return `${yyyy}/${m}/${dd} ${hh}:${mi}:${ss}`;
  };

  const doJump = () => {
    const raw = jumpToPage.trim();
    if (!raw) return;
    const p = Number(raw);
    if (!Number.isFinite(p)) return;
    const next = Math.min(Math.max(1, Math.floor(p)), Math.max(1, totalPages || 1));
    setPage(next);
  };

  return (
    <div className="space-y-6 animate-fade-in">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-gray-900">攻击日志</h1>
          <p className="text-gray-500 mt-1 text-sm">查看与分析所有被记录的攻击请求</p>
        </div>
        <div className="flex gap-3">
          {selectedIds.size > 0 && (
            <Button onClick={createProfile} disabled={creatingProfile} className="flex items-center gap-1 bg-blue-600 hover:bg-blue-700">
              <Zap className="w-4 h-4" />
              {creatingProfile ? '创建中...' : `生成画像 (${selectedIds.size})`}
            </Button>
          )}
          <Button variant="outline" onClick={openSearch} className="flex items-center gap-1">
            <Search className="w-4 h-4" />
            搜索
          </Button>
          <select
            value={filters.risk_level}
            onChange={(e) => { setFilters({ ...filters, risk_level: e.target.value }); setPage(1); }}
            className="h-9 w-32 rounded-md border border-gray-300 bg-white px-3 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
          >
            <option value="">全部级别</option>
            <option value="low">低危</option>
            <option value="medium">中危</option>
            <option value="high">高危</option>
            <option value="critical">严重</option>
          </select>
          <select
            value={filters.blocked}
            onChange={(e) => { setFilters({ ...filters, blocked: e.target.value }); setPage(1); }}
            className="h-9 w-32 rounded-md border border-gray-300 bg-white px-3 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
          >
            <option value="">全部状态</option>
            <option value="true">已拦截</option>
            <option value="false">已放行</option>
          </select>
        </div>
      </div>

      {/* 搜索/筛选弹窗 */}
      {showSearchModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-[70] p-4">
          <div className="bg-white rounded-lg w-full max-w-xl flex flex-col">
            <div className="flex items-center justify-between px-6 py-4 border-b border-gray-200">
              <div>
                <h2 className="text-xl font-bold text-gray-900">筛选与搜索</h2>
                <p className="text-sm text-gray-500 mt-1">当前筛选：{activeFilterText()}</p>
              </div>
              <button
                onClick={() => setShowSearchModal(false)}
                className="p-2 text-gray-400 hover:text-gray-600 hover:bg-gray-100 rounded-lg transition-colors"
                aria-label="关闭"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="px-6 py-5 space-y-5">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block mb-1 text-sm font-medium text-gray-700">风险级别</label>
                  <select
                    value={searchForm.risk_level}
                    onChange={(e) => setSearchForm((p) => ({ ...p, risk_level: e.target.value }))}
                    className="h-10 w-full rounded-md border border-gray-300 bg-white px-3 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
                  >
                    <option value="">全部</option>
                    <option value="low">低危</option>
                    <option value="medium">中危</option>
                    <option value="high">高危</option>
                    <option value="critical">严重</option>
                  </select>
                </div>
                <div>
                  <label className="block mb-1 text-sm font-medium text-gray-700">状态</label>
                  <select
                    value={searchForm.blocked}
                    onChange={(e) => setSearchForm((p) => ({ ...p, blocked: e.target.value }))}
                    className="h-10 w-full rounded-md border border-gray-300 bg-white px-3 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
                  >
                    <option value="">全部</option>
                    <option value="true">已拦截</option>
                    <option value="false">已放行</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="block mb-1 text-sm font-medium text-gray-700">匹配方式</label>
                  <select
                    value={searchForm.match_mode}
                    onChange={(e) => setSearchForm((p) => ({ ...p, match_mode: e.target.value as Filters['match_mode'] }))}
                    className="h-10 w-full rounded-md border border-gray-300 bg-white px-3 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
                  >
                    <option value="contains">包含</option>
                    <option value="exact">精确</option>
                    <option value="prefix">前缀</option>
                    <option value="suffix">后缀</option>
                  </select>
                </div>
                <div>
                  <label className="block mb-1 text-sm font-medium text-gray-700">开始时间</label>
                  <Input
                    type="datetime-local"
                    value={searchForm.start_time}
                    onChange={(e) => setSearchForm((p) => ({ ...p, start_time: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="block mb-1 text-sm font-medium text-gray-700">结束时间</label>
                  <Input
                    type="datetime-local"
                    value={searchForm.end_time}
                    onChange={(e) => setSearchForm((p) => ({ ...p, end_time: e.target.value }))}
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="col-span-2">
                  <label className="block mb-1 text-sm font-medium text-gray-700">Ray ID</label>
                  <Input
                    value={searchForm.ray_id}
                    onChange={(e) => setSearchForm((p) => ({ ...p, ray_id: e.target.value }))}
                    placeholder="例如：3f2a6c0f0a2b4d..."
                  />
                </div>
                <div>
                  <label className="block mb-1 text-sm font-medium text-gray-700">来源IP</label>
                  <Input value={searchForm.source_ip} onChange={(e) => setSearchForm((p) => ({ ...p, source_ip: e.target.value }))} placeholder="例如：192.168.1.1" />
                </div>
                <div>
                  <label className="block mb-1 text-sm font-medium text-gray-700">站点</label>
                  <Input value={searchForm.site_domain} onChange={(e) => setSearchForm((p) => ({ ...p, site_domain: e.target.value }))} placeholder="例如：example.com" />
                </div>
                <div>
                  <label className="block mb-1 text-sm font-medium text-gray-700">请求方法</label>
                  <Input value={searchForm.request_method} onChange={(e) => setSearchForm((p) => ({ ...p, request_method: e.target.value }))} placeholder="例如：GET" />
                </div>
                <div>
                  <label className="block mb-1 text-sm font-medium text-gray-700">请求路径</label>
                  <Input value={searchForm.request_path} onChange={(e) => setSearchForm((p) => ({ ...p, request_path: e.target.value }))} placeholder="例如：/api/public" />
                </div>
                <div>
                  <label className="block mb-1 text-sm font-medium text-gray-700">攻击类型</label>
                  <Input value={searchForm.attack_type} onChange={(e) => setSearchForm((p) => ({ ...p, attack_type: e.target.value }))} placeholder="例如：SQL注入" />
                </div>
                <div>
                  <label className="block mb-1 text-sm font-medium text-gray-700">匹配规则</label>
                  <Input value={searchForm.matched_pattern} onChange={(e) => setSearchForm((p) => ({ ...p, matched_pattern: e.target.value }))} placeholder="例如：CRS 942100" />
                </div>
                <div className="col-span-2">
                  <label className="block mb-1 text-sm font-medium text-gray-700">User-Agent</label>
                  <Input
                    value={searchForm.user_agent}
                    onChange={(e) => setSearchForm((p) => ({ ...p, user_agent: e.target.value }))}
                    placeholder="例如：curl/7.81.0"
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        applySearch();
                      }
                    }}
                  />
                </div>
              </div>
            </div>

            <div className="px-6 py-3 border-t border-gray-200 bg-gray-50 flex justify-end gap-2">
              <Button variant="outline" onClick={clearSearch}>清空</Button>
              <Button onClick={applySearch}>应用</Button>
            </div>
          </div>
        </div>
      )}

      {/* 表格 */}
      <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
          <table className="w-full text-xs">
            <thead className="bg-gray-50 border-b border-gray-200 sticky top-0 z-10">
              <tr>
                <th className="px-2 py-2 text-center font-medium text-gray-600 w-10">
                  <button
                    onClick={toggleSelectAll}
                    className="text-gray-400 hover:text-gray-600"
                    title={selectedIds.size === logs.length && logs.length > 0 ? '取消全选' : '全选'}
                  >
                    {selectedIds.size === logs.length && logs.length > 0 ? (
                      <CheckSquare className="w-4 h-4" />
                    ) : (
                      <Square className="w-4 h-4" />
                    )}
                  </button>
                </th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">时间</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">来源IP</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">站点</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">请求</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">攻击类型</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">风险</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">状态</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-2 py-12 text-center text-gray-500">
                    暂无攻击日志
                  </td>
                </tr>
              ) : (
                logs.map((log) => (
                  <tr key={log.id} className="hover:bg-gray-50 transition-colors">
                    <td className="px-2 py-1.5 text-center">
                      <button
                        onClick={() => toggleSelect(log.id)}
                        className="text-gray-400 hover:text-gray-600"
                      >
                        {selectedIds.has(log.id) ? (
                          <CheckSquare className="w-4 h-4 text-gray-900" />
                        ) : (
                          <Square className="w-4 h-4" />
                        )}
                      </button>
                    </td>
                    <td className="px-2 py-1.5 text-gray-500 whitespace-nowrap">
                      {formatYMDHMS(log.created_at)}
                    </td>
                    <td className="px-2 py-1.5 whitespace-nowrap">
                      <div className="leading-tight">
                        <div className="font-mono text-gray-900">{log.source_ip}</div>
                        <div className="text-xs">
                          <span className="text-base">{getCountryFlag(log.source_country)}</span>
                          <span className="ml-1 text-gray-500">{getCountryName(log.source_country)}</span>
                        </div>
                      </div>
                    </td>
                    
                    <td className="px-2 py-1.5 text-gray-700 whitespace-nowrap">{log.site_domain}</td>
                    <td className="px-2 py-1.5">
                      <div className="flex items-center gap-2">
                        <span className="px-1.5 py-0.5 bg-gray-100 text-gray-600 rounded text-xs font-medium">{log.request_method}</span>
                        <span className="text-gray-600 truncate max-w-[200px]" title={log.request_path}>{log.request_path}</span>
                      </div>
                    </td>
                    <td className="px-2 py-1.5 text-gray-700 whitespace-nowrap">{getAttackTypeLabel(log.attack_type)}</td>
                    <td className="px-2 py-1.5 whitespace-nowrap">{getRiskBadge(log.risk_level)}</td>
                    <td className="px-2 py-1.5 whitespace-nowrap">
                      {log.blocked ? (
                        <span className="px-2 py-1 bg-red-100 text-red-700 rounded text-xs font-medium">已拦截</span>
                      ) : (
                        <span className="px-2 py-1 bg-green-100 text-green-700 rounded text-xs font-medium">放行</span>
                      )}
                    </td>
                    <td className="px-2 py-1.5">
                      <button
                        onClick={() => setSelectedLog(log)}
                        className="p-1.5 text-gray-400 hover:text-gray-900 hover:bg-gray-100 rounded transition-colors"
                        title="查看详情"
                      >
                        <Eye className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* 分页 */}
        {logs.length > 0 && (
          <div className="flex items-center justify-between px-4 py-3 border-t border-gray-200 bg-gray-50">
            <div className="flex items-center gap-4">
              <span className="text-sm text-gray-500">
                共 {total} 条记录
              </span>
              <div className="flex items-center gap-2">
                <span className="text-sm text-gray-500">每页</span>
                <select
                  value={pageSize}
                  onChange={(e) => {
                    setPageSize(Number(e.target.value));
                    setPage(1);
                  }}
                  className="h-8 rounded border border-gray-300 bg-white px-2 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
                >
                  <option value="10">10</option>
                  <option value="20">20</option>
                  <option value="50">50</option>
                  <option value="100">100</option>
                </select>
                <span className="text-sm text-gray-500">条</span>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => setPage(Math.max(1, page - 1))}
                disabled={page === 1}
                className="px-3 py-1.5 text-sm rounded border border-gray-300 hover:bg-gray-100 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
              >
                上一页
              </button>
              <div className="flex items-center gap-1">
                {(() => {
                  const pages = [];
                  const showPages = 5;
                  let start = Math.max(1, page - Math.floor(showPages / 2));
                  let end = Math.min(totalPages, start + showPages - 1);
                  if (end - start < showPages - 1) {
                    start = Math.max(1, end - showPages + 1);
                  }
                  if (start > 1) {
                    pages.push(
                      <button key={1} onClick={() => setPage(1)} className="px-3 py-1.5 text-sm rounded border border-gray-300 hover:bg-gray-100 transition-colors">
                        1
                      </button>
                    );
                    if (start > 2) {
                      pages.push(<span key="start-ellipsis" className="px-2 text-gray-500">...</span>);
                    }
                  }
                  for (let i = start; i <= end; i++) {
                    pages.push(
                      <button
                        key={i}
                        onClick={() => setPage(i)}
                        className={`px-3 py-1.5 text-sm rounded border transition-colors ${
                          i === page
                            ? 'bg-gray-900 text-white border-gray-900'
                            : 'border-gray-300 hover:bg-gray-100'
                        }`}
                      >
                        {i}
                      </button>
                    );
                  }
                  if (end < totalPages) {
                    if (end < totalPages - 1) {
                      pages.push(<span key="end-ellipsis" className="px-2 text-gray-500">...</span>);
                    }
                    pages.push(
                      <button key={totalPages} onClick={() => setPage(totalPages)} className="px-3 py-1.5 text-sm rounded border border-gray-300 hover:bg-gray-100 transition-colors">
                        {totalPages}
                      </button>
                    );
                  }
                  return pages;
                })()}
              </div>
              <button
                onClick={() => setPage(Math.min(totalPages, page + 1))}
                disabled={page >= totalPages}
                className="px-3 py-1.5 text-sm rounded border border-gray-300 hover:bg-gray-100 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
              >
                下一页
              </button>
              <div className="flex items-center gap-2 ml-2">
                <span className="text-sm text-gray-500">跳至</span>
                <Input
                  value={jumpToPage}
                  onChange={(e) => setJumpToPage(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      doJump();
                    }
                  }}
                  inputMode="numeric"
                  placeholder="页码"
                  className="h-8 w-16 text-center"
                />
                <span className="text-sm text-gray-500">页</span>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* 详情模态框 */}
      {selectedLog && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <Card className="w-full max-w-3xl max-h-[90vh] overflow-auto">
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle>攻击详情</CardTitle>
              <Button variant="outline" size="sm" onClick={() => setSelectedLog(null)}>
                关闭
              </Button>
            </CardHeader>
            <CardContent className="space-y-6 animate-fade-in">
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-1">
                  <label className="text-xs font-medium text-gray-500 uppercase">来源IP</label>
                  <p className="font-mono text-gray-900">{selectedLog.source_ip}</p>
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium text-gray-500 uppercase">Ray ID</label>
                  <p className="font-mono text-gray-900 break-all">{selectedLog.ray_id || '-'}</p>
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium text-gray-500 uppercase">归属国家</label>
                  <p className="text-gray-900">
                    <span className="text-2xl">{getCountryFlag(selectedLog.source_country)}</span>
                    <span className="ml-2">{getCountryName(selectedLog.source_country)}</span>
                  </p>
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium text-gray-500 uppercase">目标站点</label>
                  <p className="text-gray-900">{selectedLog.site_domain}</p>
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium text-gray-500 uppercase">请求方法</label>
                  <p className="text-gray-900">{selectedLog.request_method}</p>
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium text-gray-500 uppercase">风险级别</label>
                  <p>{getRiskBadge(selectedLog.risk_level)}</p>
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium text-gray-500 uppercase">攻击类型</label>
                  <p className="text-gray-900">{getAttackTypeLabel(selectedLog.attack_type)}</p>
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium text-gray-500 uppercase">状态</label>
                  <p>{selectedLog.blocked ? 
                    <span className="px-2 py-1 bg-red-100 text-red-700 rounded text-xs font-medium">已拦截</span> : 
                    <span className="px-2 py-1 bg-green-100 text-green-700 rounded text-xs font-medium">已放行</span>}
                  </p>
                </div>
              </div>
              
              <div className="space-y-1">
                <label className="text-xs font-medium text-gray-500 uppercase">请求路径</label>
                <p className="font-mono text-sm text-gray-700 break-all bg-gray-50 p-3 rounded-lg border border-gray-200">{selectedLog.request_path}</p>
              </div>

              <div className="space-y-1">
                <label className="text-xs font-medium text-gray-500 uppercase">请求负载</label>
                <pre className="p-3 bg-gray-50 border border-gray-200 rounded-lg text-sm text-gray-700 overflow-auto max-h-60 font-mono whitespace-pre-wrap break-words">
                  {(() => {
                    const decodedQuery = selectedLog.request_query ? safeDecodeURIComponent(selectedLog.request_query) : '';
                    const body = selectedLog.request_body || '';
                    const parts: string[] = [];
                    if (decodedQuery.trim()) parts.push(`[query]\n${decodedQuery}`);
                    if (body.trim()) parts.push(`[body]\n${body}`);
                    return parts.length ? parts.join('\n\n') : '无';
                  })()}
                </pre>
              </div>
              
              {selectedLog.request_query && (
                <div className="space-y-1">
                  <label className="text-xs font-medium text-gray-500 uppercase">查询参数</label>
                  <pre className="p-3 bg-gray-50 border border-gray-200 rounded-lg text-sm text-gray-700 overflow-auto font-mono">
                    {safeDecodeURIComponent(selectedLog.request_query)}
                  </pre>
                </div>
              )}
              
              {selectedLog.request_body && (
                <div className="space-y-1">
                  <label className="text-xs font-medium text-gray-500 uppercase">请求体</label>
                  <pre className="p-3 bg-gray-50 border border-gray-200 rounded-lg text-sm text-gray-700 overflow-auto max-h-40 font-mono">
                    {selectedLog.request_body}
                  </pre>
                </div>
              )}
              
              {selectedLog.matched_pattern && (
                <div className="space-y-1">
                  <label className="text-xs font-medium text-gray-500 uppercase">匹配规则</label>
                  <p className="text-gray-900 font-medium">{selectedLog.matched_pattern}</p>
                </div>
              )}

              {selectedLog.user_agent && (
                <div className="space-y-1">
                  <label className="text-xs font-medium text-gray-500 uppercase">User-Agent</label>
                  <p className="font-mono text-sm text-gray-700 break-all">{selectedLog.user_agent}</p>
                </div>
              )}

              {/* 指纹标记功能已停用，改用 RayID 识别访客 */}

            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
