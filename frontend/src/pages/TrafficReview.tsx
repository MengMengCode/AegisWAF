import { useEffect, useMemo, useState } from 'react';
import { Eye, ChevronLeft, ChevronRight, Search, X } from 'lucide-react';
import api from '../api';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { useDialog } from '../components/ui/dialogProvider';
import { useToast } from '../components/ui/toast';
import Loading from '../components/Loading';
import { getCountryFlag, getCountryName } from '../lib/countryFlag';

interface TrafficLog {
  id: number;
  created_at: string;
  ray_id: string;
  site_domain: string;
  source_ip: string;
  source_country: string;
  request_method: string;
  request_path: string;
  request_query: string;
  response_code: number;
  duration_ms: number;
  fingerprint: string;
  request_headers: string;
  request_body: string;
  response_headers: string;
  response_body: string;
  ai_analysis: string;
}

interface ListResp {
  data: TrafficLog[];
  total: number;
  page: number;
  page_size: number;
}

interface Filters {
  match_mode: 'contains' | 'exact' | 'prefix' | 'suffix';
  start_time: string;
  end_time: string;
  ray_id: string;
  source_ip: string;
  site_domain: string;
  request_method: string;
  request_path: string;
  response_code: string;
}

export default function TrafficReview() {
  const dialog = useDialog();
  const toast = useToast();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [total, setTotal] = useState(0);
  const [rows, setRows] = useState<TrafficLog[]>([]);
  const [loading, setLoading] = useState(false);

  const [jumpToPage, setJumpToPage] = useState('');

  const [filters, setFilters] = useState<Filters>({
    match_mode: 'contains',
    start_time: '',
    end_time: '',
    ray_id: '',
    source_ip: '',
    site_domain: '',
    request_method: '',
    request_path: '',
    response_code: '',
  });
  const [showSearchModal, setShowSearchModal] = useState(false);
  const [searchForm, setSearchForm] = useState<Filters>({
    match_mode: 'contains',
    start_time: '',
    end_time: '',
    ray_id: '',
    source_ip: '',
    site_domain: '',
    request_method: '',
    request_path: '',
    response_code: '',
  });

  const [selected, setSelected] = useState<Record<number, boolean>>({});
  const [detail, setDetail] = useState<TrafficLog | null>(null);
  const [detailOpen, setDetailOpen] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string>('');
  const [aiLoading, setAiLoading] = useState(false);

  const totalPages = useMemo(() => Math.max(1, Math.ceil(total / pageSize)), [total, pageSize]);

  const activeFilterText = () => {
    const parts: string[] = [];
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
      ['状态码', filters.response_code],
    ];
    for (const [label, value] of fieldPairs) {
      if (value) parts.push(`${label}~${value}`);
    }
    return parts.length ? parts.join('，') : '无';
  };

  const doJump = () => {
    const p = Number.parseInt(jumpToPage, 10);
    const next = Math.min(Math.max(1, Math.floor(Number.isFinite(p) ? p : 1)), totalPages || 1);
    setJumpToPage('');
    if (next === page) {
      fetchList();
      return;
    }
    setPage(next);
  };

  const fetchList = async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({
        page: page.toString(),
        page_size: pageSize.toString(),
      });
      if (filters.match_mode) params.append('match_mode', filters.match_mode);
      if (filters.start_time) params.append('start_time', filters.start_time);
      if (filters.end_time) params.append('end_time', filters.end_time);
      if (filters.ray_id) params.append('ray_id', filters.ray_id);
      if (filters.source_ip) params.append('source_ip', filters.source_ip);
      if (filters.site_domain) params.append('site_domain', filters.site_domain);
      if (filters.request_method) params.append('request_method', filters.request_method);
      if (filters.request_path) params.append('request_path', filters.request_path);
      if (filters.response_code) params.append('response_code', filters.response_code);

      const res = await api.get<any, ListResp>(`/traffic-logs?${params}`);
      setRows(Array.isArray(res.data) ? res.data : []);
      setTotal(Number(res.total || 0));
    } catch (e) {
      console.error(e);
      setRows([]);
      setTotal(0);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchList();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, pageSize, filters]);

  // 10秒自动静默刷新（不触发loading状态，避免表格闪烁）
  useEffect(() => {
    const silentRefresh = async () => {
      try {
        const params = new URLSearchParams({
          page: page.toString(),
          page_size: pageSize.toString(),
        });
        if (filters.match_mode) params.append('match_mode', filters.match_mode);
        if (filters.start_time) params.append('start_time', filters.start_time);
        if (filters.end_time) params.append('end_time', filters.end_time);
        if (filters.ray_id) params.append('ray_id', filters.ray_id);
        if (filters.source_ip) params.append('source_ip', filters.source_ip);
        if (filters.site_domain) params.append('site_domain', filters.site_domain);
        if (filters.request_method) params.append('request_method', filters.request_method);
        if (filters.request_path) params.append('request_path', filters.request_path);
        if (filters.response_code) params.append('response_code', filters.response_code);

        const res = await api.get<any, ListResp>(`/traffic-logs?${params}`);
        setRows(Array.isArray(res.data) ? res.data : []);
        setTotal(Number(res.total || 0));
      } catch {
        // 静默失败
      }
    };
    const id = window.setInterval(silentRefresh, 10_000);
    return () => window.clearInterval(id);
  }, [page, pageSize, filters]);

  const openSearch = () => {
    setSearchForm(filters);
    setShowSearchModal(true);
  };

  const applySearch = () => {
    const next: Filters = {
      match_mode: searchForm.match_mode,
      start_time: searchForm.start_time,
      end_time: searchForm.end_time,
      ray_id: searchForm.ray_id.trim(),
      source_ip: searchForm.source_ip.trim(),
      site_domain: searchForm.site_domain.trim(),
      request_method: searchForm.request_method.trim(),
      request_path: searchForm.request_path.trim(),
      response_code: searchForm.response_code.trim(),
    };
    setFilters(next);
    setPage(1);
    setShowSearchModal(false);
  };

  const clearSearch = () => {
    const next: Filters = {
      match_mode: 'contains',
      start_time: '',
      end_time: '',
      ray_id: '',
      source_ip: '',
      site_domain: '',
      request_method: '',
      request_path: '',
      response_code: '',
    };
    setSearchForm(next);
    setFilters(next);
    setPage(1);
    setShowSearchModal(false);
  };

  const toggleAllOnPage = (on: boolean) => {
    const next: Record<number, boolean> = { ...selected };
    rows.forEach((r) => {
      next[r.id] = on;
    });
    setSelected(next);
  };

  const selectedIds = useMemo(() => Object.entries(selected).filter(([, v]) => v).map(([k]) => Number(k)), [selected]);

  const openDetail = async (id: number) => {
    setDetailOpen(true);
    setDetail(null);
    setDetailError('');
    setDetailLoading(true);
    try {
      // api.ts 会自动解包后端 { data: ... }，这里直接拿到 TrafficLog
      const res = await api.get<any, TrafficLog>(`/traffic-logs/${id}`);
      setDetail(res);
    } catch (e: any) {
      console.error(e);
      setDetailError(e?.response?.data?.error || '获取详情失败');
    } finally {
      setDetailLoading(false);
    }
  };

  const doAIReview = async () => {
    if (selectedIds.length === 0) return;
    setAiLoading(true);
    try {
      await api.post('/traffic-logs/ai-review', { ids: selectedIds });
      await fetchList();
      if (detail && selected[detail.id]) {
        await openDetail(detail.id);
      }
    } catch (e: any) {
      console.error(e);
      toast.error(e?.response?.data?.error || 'AI审查失败');
    } finally {
      setAiLoading(false);
    }
  };

  return (
    <div className="space-y-6 animate-fade-in">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-gray-900">流量审查</h1>
          <p className="text-gray-500 mt-1 text-sm">基于ML-WAF机器学习模型实时检测异常流量，支持查看详情与AI深度分析</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" onClick={openSearch} className="flex items-center gap-1">
            <Search className="w-4 h-4" />
            查询
          </Button>
          <Button onClick={doAIReview} disabled={aiLoading || selectedIds.length === 0}>
            {aiLoading ? 'AI审查中...' : `AI审查(${selectedIds.length})`}
          </Button>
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
                <div className="col-span-2">
                  <label className="block mb-1 text-sm font-medium text-gray-700">状态码</label>
                  <Input
                    value={searchForm.response_code}
                    onChange={(e) => setSearchForm((p) => ({ ...p, response_code: e.target.value }))}
                    placeholder="例如：200 / 403"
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
        {loading ? (
          <div className="px-4 py-12"><Loading size="sm" /></div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-gray-50 border-b border-gray-200">
                  <tr>
                    <th className="px-4 py-3 text-left font-medium text-gray-600 w-10">
                      <input
                        type="checkbox"
                        checked={rows.length > 0 && rows.every((r) => selected[r.id])}
                        onChange={(e) => toggleAllOnPage(e.target.checked)}
                        className="w-4 h-4 text-gray-600 bg-gray-100 border-gray-300 rounded focus:ring-gray-500 focus:ring-2"
                      />
                    </th>
                    <th className="px-4 py-3 text-left font-medium text-gray-600">时间</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-600">方法</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-600">域名</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-600">路径</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-600">状态码</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-600">IP</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-600">RayID</th>
                    <th className="px-4 py-3 text-left font-medium text-gray-600">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-100">
                  {rows.length === 0 ? (
                    <tr>
                      <td colSpan={9} className="px-4 py-12 text-center text-gray-500">
                        暂无数据
                      </td>
                    </tr>
                  ) : (
                    rows.map((r) => (
                      <tr key={r.id} className="hover:bg-gray-50 transition-colors">
                        <td className="px-4 py-3">
                          <input
                            type="checkbox"
                            checked={!!selected[r.id]}
                            onChange={(e) => setSelected((s) => ({ ...s, [r.id]: e.target.checked }))}
                            className="w-4 h-4 text-gray-600 bg-gray-100 border-gray-300 rounded focus:ring-gray-500 focus:ring-2"
                          />
                        </td>
                        <td className="px-4 py-3 text-gray-500 whitespace-nowrap">{new Date(r.created_at).toLocaleString()}</td>
                        <td className="px-4 py-3">
                          <span className="px-1.5 py-0.5 bg-gray-100 text-gray-600 rounded text-xs font-medium">{r.request_method}</span>
                        </td>
                        <td className="px-4 py-3 text-gray-700 whitespace-nowrap">{r.site_domain}</td>
                        <td
                          className="px-4 py-3 text-gray-600 max-w-[320px] truncate"
                          title={`${r.request_path}${r.request_query ? '?' + r.request_query : ''}`}
                        >
                          {r.request_path}{r.request_query ? '?' + r.request_query : ''}
                        </td>
                        <td className="px-4 py-3 text-gray-700 whitespace-nowrap">{r.response_code || '-'}</td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <div className="leading-tight">
                            <div className="font-mono text-gray-900">{r.source_ip}</div>
                            {r.source_country && (
                              <div className="text-sm">
                                <span className="text-lg">{getCountryFlag(r.source_country)}</span>
                                <span className="ml-1 text-xs text-gray-500">{getCountryName(r.source_country)}</span>
                              </div>
                            )}
                          </div>
                        </td>
                        <td className="px-4 py-3 text-gray-500 max-w-[160px] truncate font-mono text-xs" title={r.ray_id}>{r.ray_id || '-'}</td>
                        <td className="px-4 py-3">
                          <button
                            onClick={() => openDetail(r.id)}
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
            {rows.length > 0 && (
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
                      <option value="20">20</option>
                      <option value="50">50</option>
                      <option value="100">100</option>
                      <option value="200">200</option>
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
          </>
        )}
      </div>

      {detailOpen && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <Card className="w-full max-w-5xl max-h-[90vh] overflow-auto">
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle>流量详情</CardTitle>
                <Button variant="outline" onClick={() => { setDetailOpen(false); setDetail(null); setDetailError(''); }}>
                  关闭
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {detailLoading ? (
                <Loading size="sm" />
              ) : detailError ? (
                <div className="text-red-600 text-sm">{detailError}</div>
              ) : !detail ? (
                <div className="text-gray-400">暂无详情</div>
              ) : (
                <>
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-sm">
                    <div>
                      <div className="text-gray-500">RayID</div>
                      <div className="font-mono break-all">{detail.ray_id || '-'}</div>
                    </div>
                    <div>
                      <div className="text-gray-500">IP</div>
                      <div className="font-mono break-all">{detail.source_ip}</div>
                      {detail.source_country && (
                        <div className="text-sm mt-1">
                          <span className="text-2xl">{getCountryFlag(detail.source_country)}</span>
                          <span className="ml-2">{getCountryName(detail.source_country)}</span>
                        </div>
                      )}
                    </div>
                    <div>
                      <div className="text-gray-500">状态码 / 耗时</div>
                      <div className="font-mono break-all">{detail.response_code || '-'} / {detail.duration_ms}ms</div>
                    </div>
                  </div>

                  <div className="mt-4 space-y-4">
                    {/* 指纹标记已停用，改用 RayID 识别访客 */}
                    <div>
                      <div className="text-gray-500 text-sm mb-1">请求头（JSON）</div>
                      <pre className="bg-gray-50 border rounded-md p-3 overflow-auto text-xs">{detail.request_headers || ''}</pre>
                    </div>
                    <div>
                      <div className="text-gray-500 text-sm mb-1">请求体</div>
                      <pre className="bg-gray-50 border rounded-md p-3 overflow-auto text-xs">{detail.request_body || ''}</pre>
                    </div>
                    <div>
                      <div className="text-gray-500 text-sm mb-1">响应头（JSON）</div>
                      <pre className="bg-gray-50 border rounded-md p-3 overflow-auto text-xs">{detail.response_headers || ''}</pre>
                    </div>
                    <div>
                      <div className="text-gray-500 text-sm mb-1">响应体（媒体/二进制会自动跳过）</div>
                      <pre className="bg-gray-50 border rounded-md p-3 overflow-auto text-xs">{detail.response_body || ''}</pre>
                    </div>
                    <div>
                      <div className="text-gray-500 text-sm mb-1">AI 审查结果</div>
                      <pre className="bg-gray-50 border rounded-md p-3 overflow-auto text-xs whitespace-pre-wrap">{detail.ai_analysis || ''}</pre>
                    </div>
                  </div>
                </>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
