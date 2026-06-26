import { useState, useEffect, FormEvent } from 'react';
import { Plus, Edit, Trash2, X, Download, Upload, Search, Filter, RefreshCw } from 'lucide-react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { useDialog } from '../components/ui/dialogProvider';
import { useToast } from '../components/ui/toast';

interface Pattern {
  id: number;
  name: string;
  pattern: string;
  pattern_type: string;
  attack_type: string;
  risk_level: string;
  description: string;
  enabled: boolean;
  source: string;
  match_count: number;
  created_at: string;
  updated_at: string;
}

interface PatternStats {
  total: number;
  enabled: number;
  disabled: number;
  manual_count: number;
  ai_count: number;
  import_count: number;
  attack_log_count: number;
  total_matches: number;
}

interface PatternFormData {
  name: string;
  pattern: string;
  pattern_type: string;
  attack_type: string;
  risk_level: string;
  description: string;
  enabled: boolean;
  source: string;
}

const SOURCE_OPTIONS = [
  { value: '', label: '全部来源' },
  { value: 'manual', label: '手动添加' },
  { value: 'ai', label: 'AI添加' },
  { value: 'import', label: '导入' },
  { value: 'attack_log', label: '攻击日志' },
];

const ATTACK_TYPE_OPTIONS = [
  { value: '', label: '全部类型' },
  { value: 'sql_injection', label: 'SQL注入' },
  { value: 'xss', label: 'XSS跨站脚本' },
  { value: 'path_traversal', label: '路径遍历' },
  { value: 'command_injection', label: '命令注入' },
  { value: 'file_inclusion', label: '文件包含' },
  { value: 'ssrf', label: 'SSRF' },
  { value: 'xxe', label: 'XXE' },
  { value: 'rce', label: '远程代码执行' },
  { value: 'scanner', label: '扫描器探测' },
  { value: 'bot', label: '恶意爬虫' },
  { value: 'other', label: '其他' },
];

const RISK_LEVEL_OPTIONS = [
  { value: '', label: '全部风险' },
  { value: 'low', label: '低危' },
  { value: 'medium', label: '中危' },
  { value: 'high', label: '高危' },
  { value: 'critical', label: '严重' },
];

export default function Patterns() {
  const dialog = useDialog();
  const toast = useToast();

  const [patterns, setPatterns] = useState<Pattern[]>([]);
  const [stats, setStats] = useState<PatternStats | null>(null);
  const [loading, setLoading] = useState(false);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);

  // 筛选条件
  const [filterSource, setFilterSource] = useState('');
  const [filterAttackType, setFilterAttackType] = useState('');
  const [filterRiskLevel, setFilterRiskLevel] = useState('');
  const [filterEnabled, setFilterEnabled] = useState('');
  const [keyword, setKeyword] = useState('');
  const [searchKeyword, setSearchKeyword] = useState('');

  // 批量选择
  const [selectedIds, setSelectedIds] = useState<number[]>([]);

  // 表单弹窗
  const [showFormModal, setShowFormModal] = useState(false);
  const [editingPattern, setEditingPattern] = useState<Pattern | null>(null);
  const [formData, setFormData] = useState<PatternFormData>({
    name: '', pattern: '', pattern_type: 'regex', attack_type: '',
    risk_level: 'medium', description: '', enabled: true, source: 'manual',
  });

  // 导入弹窗
  const [showImportModal, setShowImportModal] = useState(false);
  const [importUrl, setImportUrl] = useState('');
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importing, setImporting] = useState(false);
  const [importResult, setImportResult] = useState('');

  const formatDateTime = (value?: string) => {
    if (!value) return '-';
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) return value;
    return d.toLocaleString('zh-CN', { hour12: false });
  };

  const getSourceLabel = (source: string) => {
    const map: Record<string, string> = {
      manual: '手动添加', ai: 'AI添加', import: '导入', attack_log: '攻击日志',
    };
    return map[source] || '手动添加';
  };

  const getSourceBadge = (source: string) => {
    const styles: Record<string, string> = {
      manual: 'bg-gray-100 text-gray-700',
      ai: 'bg-purple-100 text-purple-700',
      import: 'bg-blue-100 text-blue-700',
      attack_log: 'bg-orange-100 text-orange-700',
    };
    return (
      <span className={`px-2 py-1 rounded text-xs font-medium ${styles[source] || styles.manual}`}>
        {getSourceLabel(source)}
      </span>
    );
  };

  const getRiskBadge = (level: string) => {
    const styles: Record<string, string> = {
      low: 'bg-blue-100 text-blue-700',
      medium: 'bg-yellow-100 text-yellow-700',
      high: 'bg-orange-100 text-orange-700',
      critical: 'bg-red-100 text-red-700',
    };
    const labels: Record<string, string> = { low: '低危', medium: '中危', high: '高危', critical: '严重' };
    return (
      <span className={`px-2 py-1 rounded text-xs font-medium ${styles[level] || 'bg-gray-100 text-gray-700'}`}>
        {labels[level] || level}
      </span>
    );
  };

  const getAttackTypeLabel = (type: string) => {
    const map: Record<string, string> = {
      sql_injection: 'SQL注入', xss: 'XSS', path_traversal: '路径遍历',
      command_injection: '命令注入', file_inclusion: '文件包含', ssrf: 'SSRF',
      xxe: 'XXE', rce: '远程代码执行', scanner: '扫描器', bot: '恶意爬虫', other: '其他',
    };
    return map[type] || type || '-';
  };

  const ToggleSwitch = ({ checked, onClick, title }: { checked: boolean; onClick: () => void; title?: string }) => (
    <button type="button" onClick={onClick} title={title} aria-pressed={checked}
      className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors ${checked ? 'bg-gray-900' : 'bg-gray-200'}`}>
      <span className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform ${checked ? 'translate-x-5' : 'translate-x-1'}`} />
    </button>
  );

  useEffect(() => { loadPatterns(); loadStats(); }, [page, pageSize, filterSource, filterAttackType, filterRiskLevel, filterEnabled, searchKeyword]);

  const loadPatterns = async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      params.set('page', String(page));
      params.set('page_size', String(pageSize));
      if (filterSource) params.set('source', filterSource);
      if (filterAttackType) params.set('attack_type', filterAttackType);
      if (filterRiskLevel) params.set('risk_level', filterRiskLevel);
      if (filterEnabled) params.set('enabled', filterEnabled);
      if (searchKeyword) params.set('keyword', searchKeyword);

      const resp: any = await api.get(`/patterns?${params.toString()}`);
      setPatterns(resp.data || []);
      setTotal(resp.total || 0);
    } catch (e: any) {
      toast.error('加载失败: ' + (e?.response?.data?.error || e?.message));
    } finally {
      setLoading(false);
    }
  };

  const loadStats = async () => {
    try {
      const resp = await api.get('/patterns/stats');
      setStats(resp.data || null);
    } catch (e) {
      console.error('加载统计失败', e);
    }
  };

  const handleSearch = () => {
    setPage(1);
    setSearchKeyword(keyword);
  };

  const handleToggle = async (id: number) => {
    try {
      await api.put(`/patterns/${id}/toggle`);
      loadPatterns();
      loadStats();
    } catch (e: any) {
      toast.error('切换失败: ' + (e?.response?.data?.error || e?.message));
    }
  };

  const handleDelete = async (id: number) => {
    const ok = await dialog.confirm({ title: '确认删除', message: '确定要删除此规则吗？', danger: true, confirmText: '删除' });
    if (!ok) return;
    try {
      await api.delete(`/patterns/${id}`);
      loadPatterns();
      loadStats();
      toast.success('删除成功');
    } catch (e: any) {
      toast.error('删除失败: ' + (e?.response?.data?.error || e?.message));
    }
  };

  const handleBatchDelete = async () => {
    if (selectedIds.length === 0) { toast.warning('请先选择规则'); return; }
    const ok = await dialog.confirm({ title: '批量删除', message: `确定要删除选中的 ${selectedIds.length} 条规则吗？`, danger: true, confirmText: '删除' });
    if (!ok) return;
    try {
      await api.post('/patterns/batch-delete', { ids: selectedIds });
      setSelectedIds([]);
      loadPatterns();
      loadStats();
      toast.success('批量删除成功');
    } catch (e: any) {
      toast.error('批量删除失败: ' + (e?.response?.data?.error || e?.message));
    }
  };

  const handleBatchToggle = async (enabled: boolean) => {
    if (selectedIds.length === 0) { toast.warning('请先选择规则'); return; }
    try {
      await api.post('/patterns/batch-toggle', { ids: selectedIds, enabled });
      setSelectedIds([]);
      loadPatterns();
      loadStats();
      toast.success(enabled ? '批量启用成功' : '批量禁用成功');
    } catch (e: any) {
      toast.error('操作失败: ' + (e?.response?.data?.error || e?.message));
    }
  };

  const openCreateModal = () => {
    setEditingPattern(null);
    setFormData({ name: '', pattern: '', pattern_type: 'regex', attack_type: '', risk_level: 'medium', description: '', enabled: true, source: 'manual' });
    setShowFormModal(true);
  };

  const openEditModal = (p: Pattern) => {
    setEditingPattern(p);
    setFormData({ name: p.name, pattern: p.pattern, pattern_type: p.pattern_type, attack_type: p.attack_type, risk_level: p.risk_level, description: p.description, enabled: p.enabled, source: p.source || 'manual' });
    setShowFormModal(true);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      if (editingPattern) {
        await api.put(`/patterns/${editingPattern.id}`, formData);
        toast.success('更新成功');
      } else {
        await api.post('/patterns', formData);
        toast.success('创建成功');
      }
      setShowFormModal(false);
      loadPatterns();
      loadStats();
    } catch (e: any) {
      toast.error('保存失败: ' + (e?.response?.data?.error || e?.message));
    }
  };

  const handleImportFromUrl = async () => {
    if (!importUrl.trim()) { setImportResult('请输入URL'); return; }
    setImporting(true);
    setImportResult('');
    try {
      const resp: any = await api.post('/patterns/import-url', { url: importUrl.trim() });
      setImportResult(`导入成功：新增 ${resp.inserted || 0} 条，跳过 ${resp.skipped || 0} 条`);
      loadPatterns();
      loadStats();
    } catch (e: any) {
      setImportResult('导入失败: ' + (e?.response?.data?.error || e?.message));
    } finally {
      setImporting(false);
    }
  };

  const handleImportFromFile = async () => {
    if (!importFile) { setImportResult('请选择文件'); return; }
    setImporting(true);
    setImportResult('');
    try {
      const form = new FormData();
      form.append('file', importFile);
      const resp: any = await api.post('/patterns/import', form, { headers: { 'Content-Type': 'multipart/form-data' } });
      setImportResult(`导入成功：新增 ${resp.inserted || 0} 条，跳过 ${resp.skipped || 0} 条`);
      loadPatterns();
      loadStats();
    } catch (e: any) {
      setImportResult('导入失败: ' + (e?.response?.data?.error || e?.message));
    } finally {
      setImporting(false);
    }
  };

  const handleExport = (format: 'json' | 'csv') => {
    const params = new URLSearchParams();
    params.set('format', format);
    if (filterSource) params.set('source', filterSource);
    if (filterAttackType) params.set('attack_type', filterAttackType);
    if (filterEnabled) params.set('enabled', filterEnabled);
    window.open(`/api/patterns/export?${params.toString()}`, '_blank');
  };

  const handleMigrate = async () => {
    const ok = await dialog.confirm({ title: '迁移旧数据', message: '将根据旧字段(auto_added, ruleset_id)自动设置source字段，是否继续？', confirmText: '迁移' });
    if (!ok) return;
    try {
      const resp: any = await api.post('/patterns/migrate');
      toast.success(resp.message || '迁移完成');
      loadPatterns();
      loadStats();
    } catch (e: any) {
      toast.error('迁移失败: ' + (e?.response?.data?.error || e?.message));
    }
  };

  const isSelected = (id: number) => selectedIds.includes(id);
  const toggleSelect = (id: number) => setSelectedIds(prev => prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]);
  const isAllSelected = patterns.length > 0 && patterns.every(p => selectedIds.includes(p.id));
  const toggleSelectAll = () => {
    if (isAllSelected) setSelectedIds(prev => prev.filter(id => !patterns.some(p => p.id === id)));
    else setSelectedIds(prev => [...new Set([...prev, ...patterns.map(p => p.id)])]);
  };

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="space-y-6 animate-fade-in">
      {/* 页面标题 */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-gray-900">攻击特征管理</h1>
          <p className="text-gray-500 mt-1 text-sm">管理所有攻击检测规则，支持按来源分类筛选</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" onClick={() => setShowImportModal(true)} className="flex items-center gap-1">
            <Upload className="w-4 h-4" /> 导入
          </Button>
          <Button variant="outline" onClick={() => handleExport('json')} className="flex items-center gap-1">
            <Download className="w-4 h-4" /> 导出
          </Button>
          <Button onClick={openCreateModal} className="flex items-center gap-1">
            <Plus className="w-4 h-4" /> 新建规则
          </Button>
        </div>
      </div>

      {/* 统计卡片 */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-8 gap-4">
          <div className="bg-white border border-gray-200 rounded-lg p-4">
            <div className="text-2xl font-bold text-gray-900">{stats.total}</div>
            <div className="text-sm text-gray-500">总规则数</div>
          </div>
          <div className="bg-white border border-gray-200 rounded-lg p-4">
            <div className="text-2xl font-bold text-green-600">{stats.enabled}</div>
            <div className="text-sm text-gray-500">已启用</div>
          </div>
          <div className="bg-white border border-gray-200 rounded-lg p-4">
            <div className="text-2xl font-bold text-gray-400">{stats.disabled}</div>
            <div className="text-sm text-gray-500">已禁用</div>
          </div>
          <div className="bg-white border border-gray-200 rounded-lg p-4">
            <div className="text-2xl font-bold text-gray-700">{stats.manual_count}</div>
            <div className="text-sm text-gray-500">手动添加</div>
          </div>
          <div className="bg-white border border-gray-200 rounded-lg p-4">
            <div className="text-2xl font-bold text-purple-600">{stats.ai_count}</div>
            <div className="text-sm text-gray-500">AI添加</div>
          </div>
          <div className="bg-white border border-gray-200 rounded-lg p-4">
            <div className="text-2xl font-bold text-blue-600">{stats.import_count}</div>
            <div className="text-sm text-gray-500">导入</div>
          </div>
          <div className="bg-white border border-gray-200 rounded-lg p-4">
            <div className="text-2xl font-bold text-orange-600">{stats.attack_log_count}</div>
            <div className="text-sm text-gray-500">攻击日志</div>
          </div>
          <div className="bg-white border border-gray-200 rounded-lg p-4">
            <div className="text-2xl font-bold text-red-600">{stats.total_matches.toLocaleString()}</div>
            <div className="text-sm text-gray-500">总匹配次数</div>
          </div>
        </div>
      )}

      {/* 筛选栏 */}
      <div className="bg-white border border-gray-200 rounded-lg p-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <Filter className="w-4 h-4 text-gray-400" />
            <select value={filterSource} onChange={e => { setFilterSource(e.target.value); setPage(1); }}
              className="border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900">
              {SOURCE_OPTIONS.map(opt => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
            </select>
          </div>
          <select value={filterAttackType} onChange={e => { setFilterAttackType(e.target.value); setPage(1); }}
            className="border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900">
            {ATTACK_TYPE_OPTIONS.map(opt => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
          </select>
          <select value={filterRiskLevel} onChange={e => { setFilterRiskLevel(e.target.value); setPage(1); }}
            className="border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900">
            {RISK_LEVEL_OPTIONS.map(opt => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
          </select>
          <select value={filterEnabled} onChange={e => { setFilterEnabled(e.target.value); setPage(1); }}
            className="border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900">
            <option value="">全部状态</option>
            <option value="true">已启用</option>
            <option value="false">已禁用</option>
          </select>
          <div className="flex items-center gap-2 flex-1 min-w-[200px]">
            <Input value={keyword} onChange={e => setKeyword(e.target.value)} placeholder="搜索名称/规则/描述..."
              onKeyDown={e => e.key === 'Enter' && handleSearch()} className="flex-1" />
            <Button variant="outline" onClick={handleSearch}><Search className="w-4 h-4" /></Button>
          </div>
          <Button variant="outline" onClick={() => { loadPatterns(); loadStats(); }} title="刷新">
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </Button>
        </div>

        {/* 批量操作 */}
        {selectedIds.length > 0 && (
          <div className="mt-3 pt-3 border-t border-gray-200 flex items-center gap-3">
            <span className="text-sm text-gray-600">已选择 {selectedIds.length} 条</span>
            <Button size="sm" variant="outline" onClick={() => handleBatchToggle(true)}>批量启用</Button>
            <Button size="sm" variant="outline" onClick={() => handleBatchToggle(false)}>批量禁用</Button>
            <Button size="sm" variant="outline" onClick={handleBatchDelete} className="text-red-600 hover:text-red-700">批量删除</Button>
            <Button size="sm" variant="outline" onClick={() => setSelectedIds([])}>取消选择</Button>
          </div>
        )}
      </div>

      {/* 规则表格 */}
      <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-gray-50 border-b border-gray-200">
              <tr>
                <th className="px-4 py-3 text-left">
                  <input type="checkbox" checked={isAllSelected} onChange={toggleSelectAll}
                    className="rounded border-gray-300 text-gray-900 focus:ring-gray-900" />
                </th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">状态</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">名称</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">来源</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">攻击类型</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">风险等级</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">匹配次数</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">创建时间</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {loading ? (
                <tr><td colSpan={9} className="px-4 py-12 text-center text-gray-500">加载中...</td></tr>
              ) : patterns.length === 0 ? (
                <tr><td colSpan={9} className="px-4 py-12 text-center text-gray-500">暂无数据</td></tr>
              ) : patterns.map(p => (
                <tr key={p.id} className="hover:bg-gray-50 transition-colors">
                  <td className="px-4 py-3">
                    <input type="checkbox" checked={isSelected(p.id)} onChange={() => toggleSelect(p.id)}
                      className="rounded border-gray-300 text-gray-900 focus:ring-gray-900" />
                  </td>
                  <td className="px-4 py-3">
                    <ToggleSwitch checked={p.enabled} onClick={() => handleToggle(p.id)} title={p.enabled ? '点击禁用' : '点击启用'} />
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-medium text-gray-900 max-w-[200px] truncate" title={p.name}>{p.name}</div>
                    <div className="text-xs text-gray-500 font-mono max-w-[200px] truncate" title={p.pattern}>{p.pattern}</div>
                  </td>
                  <td className="px-4 py-3">{getSourceBadge(p.source)}</td>
                  <td className="px-4 py-3 text-gray-600">{getAttackTypeLabel(p.attack_type)}</td>
                  <td className="px-4 py-3">{getRiskBadge(p.risk_level)}</td>
                  <td className="px-4 py-3">
                    <span className="px-2 py-1 bg-gray-100 text-gray-700 rounded text-xs">{p.match_count.toLocaleString()}</span>
                  </td>
                  <td className="px-4 py-3 text-gray-600 whitespace-nowrap">{formatDateTime(p.created_at)}</td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-1">
                      <button onClick={() => openEditModal(p)} className="p-1.5 text-gray-400 hover:text-gray-600 hover:bg-gray-100 rounded" title="编辑">
                        <Edit className="w-4 h-4" />
                      </button>
                      <button onClick={() => handleDelete(p.id)} className="p-1.5 text-gray-400 hover:text-red-600 hover:bg-red-50 rounded" title="删除">
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* 分页 */}
        <div className="px-4 py-3 border-t border-gray-200 flex items-center justify-between">
          <div className="text-sm text-gray-500">共 {total} 条记录</div>
          <div className="flex items-center gap-2">
            <select value={pageSize} onChange={e => { setPageSize(Number(e.target.value)); setPage(1); }}
              className="border border-gray-300 rounded-md px-2 py-1 text-sm">
              {[10, 20, 50, 100].map(n => <option key={n} value={n}>{n}条/页</option>)}
            </select>
            <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage(p => p - 1)}>上一页</Button>
            <span className="text-sm text-gray-600">{page} / {totalPages}</span>
            <Button variant="outline" size="sm" disabled={page >= totalPages} onClick={() => setPage(p => p + 1)}>下一页</Button>
          </div>
        </div>
      </div>

      {/* 新建/编辑弹窗 */}
      {showFormModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-white rounded-lg w-full max-w-xl flex flex-col max-h-[90vh]">
            <div className="flex items-center justify-between px-6 py-4 border-b border-gray-200">
              <h2 className="text-xl font-bold text-gray-900">{editingPattern ? '编辑规则' : '新建规则'}</h2>
              <button onClick={() => setShowFormModal(false)} className="p-2 text-gray-400 hover:text-gray-600 hover:bg-gray-100 rounded-lg">
                <X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleSubmit} className="px-6 py-5 space-y-4 overflow-y-auto">
              <div className="space-y-2">
                <label className="block text-sm font-medium text-gray-700">规则名称 <span className="text-red-500">*</span></label>
                <Input value={formData.name} onChange={e => setFormData(f => ({ ...f, name: e.target.value }))} required placeholder="例如：SQL注入检测" />
              </div>
              <div className="space-y-2">
                <label className="block text-sm font-medium text-gray-700">匹配规则 <span className="text-red-500">*</span></label>
                <textarea value={formData.pattern} onChange={e => setFormData(f => ({ ...f, pattern: e.target.value }))} required
                  placeholder="正则表达式或字符串" rows={3}
                  className="w-full rounded-md border border-gray-300 bg-white px-3 py-2 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-gray-900" />
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <label className="block text-sm font-medium text-gray-700">匹配类型</label>
                  <select value={formData.pattern_type} onChange={e => setFormData(f => ({ ...f, pattern_type: e.target.value }))}
                    className="w-full border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900">
                    <option value="regex">正则表达式</option>
                    <option value="string">字符串匹配</option>
                  </select>
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium text-gray-700">攻击类型</label>
                  <select value={formData.attack_type} onChange={e => setFormData(f => ({ ...f, attack_type: e.target.value }))}
                    className="w-full border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900">
                    {ATTACK_TYPE_OPTIONS.filter(o => o.value).map(opt => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <label className="block text-sm font-medium text-gray-700">风险等级</label>
                  <select value={formData.risk_level} onChange={e => setFormData(f => ({ ...f, risk_level: e.target.value }))}
                    className="w-full border border-gray-300 rounded-md px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900">
                    {RISK_LEVEL_OPTIONS.filter(o => o.value).map(opt => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
                  </select>
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium text-gray-700">启用状态</label>
                  <div className="flex items-center h-10">
                    <ToggleSwitch checked={formData.enabled} onClick={() => setFormData(f => ({ ...f, enabled: !f.enabled }))} />
                    <span className="ml-2 text-sm text-gray-600">{formData.enabled ? '已启用' : '已禁用'}</span>
                  </div>
                </div>
              </div>
              <div className="space-y-2">
                <label className="block text-sm font-medium text-gray-700">描述</label>
                <textarea value={formData.description} onChange={e => setFormData(f => ({ ...f, description: e.target.value }))}
                  placeholder="规则描述（可选）" rows={2}
                  className="w-full rounded-md border border-gray-300 bg-white px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900" />
              </div>
            </form>
            <div className="px-6 py-3 border-t border-gray-200 bg-gray-50 flex justify-end gap-2">
              <Button variant="outline" onClick={() => setShowFormModal(false)}>取消</Button>
              <Button onClick={(e: any) => handleSubmit(e)}>保存</Button>
            </div>
          </div>
        </div>
      )}

      {/* 导入弹窗 */}
      {showImportModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-white rounded-lg w-full max-w-xl flex flex-col">
            <div className="flex items-center justify-between px-6 py-4 border-b border-gray-200">
              <div>
                <h2 className="text-xl font-bold text-gray-900">导入规则</h2>
                <p className="text-sm text-gray-500 mt-1">支持从URL或本地文件导入JSON格式的规则</p>
              </div>
              <button onClick={() => { setShowImportModal(false); setImportResult(''); }}
                className="p-2 text-gray-400 hover:text-gray-600 hover:bg-gray-100 rounded-lg">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="px-6 py-5 space-y-5">
              <div className="space-y-2">
                <label className="block text-sm font-medium text-gray-700">从URL导入</label>
                <div className="flex gap-2">
                  <Input value={importUrl} onChange={e => setImportUrl(e.target.value)} placeholder="https://example.com/rules.json" className="flex-1" />
                  <Button onClick={handleImportFromUrl} disabled={importing}>{importing ? '导入中...' : '导入'}</Button>
                </div>
              </div>
              <div className="border-t border-gray-200" />
              <div className="space-y-2">
                <label className="block text-sm font-medium text-gray-700">从文件导入</label>
                <input type="file" accept="application/json" onChange={e => setImportFile(e.target.files?.[0] || null)}
                  className="block w-full text-sm text-gray-700 file:mr-4 file:py-2 file:px-4 file:rounded-md file:border file:border-gray-300 file:bg-gray-50 file:text-gray-700 hover:file:bg-gray-100" />
                <div className="flex justify-end">
                  <Button onClick={handleImportFromFile} disabled={importing}>{importing ? '导入中...' : '上传并导入'}</Button>
                </div>
              </div>
              {importResult && (
                <div className="text-sm rounded-md border border-gray-200 bg-gray-50 px-3 py-2 text-gray-700">{importResult}</div>
              )}
              <div className="border-t border-gray-200 pt-4">
                <p className="text-xs text-gray-500 mb-2">JSON格式示例：</p>
                <pre className="text-xs bg-gray-100 p-2 rounded overflow-x-auto">{`[
  {
    "name": "SQL注入检测",
    "pattern": "(?i)(union|select|insert|update|delete|drop)\\\\s",
    "pattern_type": "regex",
    "attack_type": "sql_injection",
    "risk_level": "high",
    "description": "检测SQL注入攻击"
  }
]`}</pre>
              </div>
            </div>
            <div className="px-6 py-3 border-t border-gray-200 bg-gray-50 flex justify-between">
              <Button variant="outline" onClick={handleMigrate} className="text-orange-600">迁移旧数据</Button>
              <Button variant="outline" onClick={() => { setShowImportModal(false); setImportResult(''); }}>关闭</Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
