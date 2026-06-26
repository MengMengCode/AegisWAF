import { useEffect, useState } from 'react';
import { Plus, Edit, Trash2, X, ToggleLeft, ToggleRight, Shield, Globe, Clock, Server, FileText } from 'lucide-react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { Card, CardContent } from '../components/ui/card';
import { useDialog } from '../components/ui/dialogProvider';
import { useToast } from '../components/ui/toast';
import { getCountryName, commonCountries } from '../lib/countryFlag';

interface Site {
  id: number;
  domain: string;
}

interface IPRestriction {
  id: number;
  name: string;
  description: string;
  site_id: number;
  site_domain: string;
  enabled: boolean;
  priority: number;
  action: 'allow' | 'block';
  ip_condition: 'none' | 'in' | 'not_in';
  ip_list: string[];
  country_condition: 'none' | 'in' | 'not_in';
  country_list: string[];
  rate_limit_enabled: boolean;
  rate_limit_requests: number;
  rate_limit_window: number;
  path_condition: 'none' | 'in' | 'not_in';
  path_list: string[];
  block_duration: number; // 封禁时长（秒），0表示永久
  expires_at?: string | null; // 规则过期时间
  created_at: string;
  updated_at: string;
}

interface RuleFormData {
  name: string;
  description: string;
  site_id: number;
  enabled: boolean;
  priority: number;
  action: 'allow' | 'block';
  ip_condition: 'none' | 'in' | 'not_in';
  ip_list: string[];
  country_condition: 'none' | 'in' | 'not_in';
  country_list: string[];
  rate_limit_enabled: boolean;
  rate_limit_requests: number;
  rate_limit_window: number;
  path_condition: 'none' | 'in' | 'not_in';
  path_list: string[];
  block_duration: number;
  expires_at: string; // 规则过期时间
}

const defaultFormData: RuleFormData = {
  name: '',
  description: '',
  site_id: 0,
  enabled: true,
  priority: 0,
  action: 'block',
  ip_condition: 'none',
  ip_list: [],
  country_condition: 'none',
  country_list: [],
  rate_limit_enabled: false,
  rate_limit_requests: 100,
  rate_limit_window: 60,
  path_condition: 'none',
  path_list: [],
  block_duration: 3600, // 默认1小时
  expires_at: '', // 默认永久有效
};

// 使用 countryFlag 库中的 commonCountries 和 getCountryName

export default function IPRestrictions() {
  const dialog = useDialog();
  const toast = useToast();

  const [globalEnabled, setGlobalEnabled] = useState(false);
  const [loadingEnabled, setLoadingEnabled] = useState(true);
  const [rules, setRules] = useState<IPRestriction[]>([]);
  const [sites, setSites] = useState<Site[]>([]);
  const [loading, setLoading] = useState(true);

  const [showFormModal, setShowFormModal] = useState(false);
  const [editingRule, setEditingRule] = useState<IPRestriction | null>(null);
  const [formData, setFormData] = useState<RuleFormData>(defaultFormData);

  const [ipInput, setIpInput] = useState('');
  const [countryInput, setCountryInput] = useState('');
  const [pathInput, setPathInput] = useState('');

  // 加载全局开关状态
  const loadGlobalEnabled = async () => {
    try {
      const res = await api.get<any, { enabled: boolean }>('/ip-restrictions/enabled');
      setGlobalEnabled(res.enabled);
    } catch {
      setGlobalEnabled(false);
    } finally {
      setLoadingEnabled(false);
    }
  };

  // 加载规则列表
  const loadRules = async () => {
    try {
      const res = await api.get<any, IPRestriction[]>('/ip-restrictions?page_size=100');
      // axios拦截器已经解包了 {data: []} 为 []
      setRules(Array.isArray(res) ? res : []);
    } catch (error) {
      console.error('加载IP限制规则失败:', error);
      setRules([]);
    } finally {
      setLoading(false);
    }
  };

  // 加载站点列表
  const loadSites = async () => {
    try {
      const res = await api.get<any, Site[]>('/sites');
      setSites(res || []);
    } catch {
      setSites([]);
    }
  };

  useEffect(() => {
    loadGlobalEnabled();
    loadRules();
    loadSites();
  }, []);

  // 切换全局开关
  const toggleGlobalEnabled = async () => {
    try {
      const res = await api.put<any, { enabled: boolean }>('/ip-restrictions/enabled', { enabled: !globalEnabled });
      setGlobalEnabled(res.enabled);
    } catch (error: any) {
      toast.error(error?.response?.data?.error || '操作失败');
    }
  };

  // 打开新建弹窗
  const openCreateModal = () => {
    setEditingRule(null);
    setFormData({ ...defaultFormData });
    setIpInput('');
    setCountryInput('');
    setPathInput('');
    setShowFormModal(true);
  };

  // 打开编辑弹窗
  const openEditModal = (rule: IPRestriction) => {
    setEditingRule(rule);
    setFormData({
      name: rule.name,
      description: rule.description,
      site_id: rule.site_id,
      enabled: rule.enabled,
      priority: rule.priority,
      action: rule.action,
      ip_condition: rule.ip_condition,
      ip_list: rule.ip_list || [],
      country_condition: rule.country_condition,
      country_list: rule.country_list || [],
      rate_limit_enabled: rule.rate_limit_enabled,
      rate_limit_requests: rule.rate_limit_requests,
      rate_limit_window: rule.rate_limit_window,
      path_condition: rule.path_condition,
      path_list: rule.path_list || [],
      block_duration: rule.block_duration,
      expires_at: rule.expires_at ? new Date(rule.expires_at).toISOString().slice(0, 16) : '',
    });
    setIpInput('');
    setCountryInput('');
    setPathInput('');
    setShowFormModal(true);
  };

  // 保存规则
  const saveRule = async () => {
    if (!formData.name.trim()) {
      toast.warning('请输入规则名称');
      return;
    }

    // 至少启用一个条件
    const hasCondition = 
      formData.ip_condition !== 'none' || 
      formData.country_condition !== 'none' || 
      formData.rate_limit_enabled ||
      formData.path_condition !== 'none';
    
    if (!hasCondition) {
      toast.warning('请至少配置一个限制条件（IP/国家/路径/速率）');
      return;
    }

    try {
      const payload = {
        ...formData,
        expires_at: formData.expires_at ? new Date(formData.expires_at).toISOString() : null,
      };

      if (editingRule) {
        await api.put(`/ip-restrictions/${editingRule.id}`, payload);
      } else {
        await api.post('/ip-restrictions', payload);
      }
      setShowFormModal(false);
      loadRules();
    } catch (error: any) {
      toast.error(error?.response?.data?.error || '保存失败');
    }
  };

  // 删除规则
  const deleteRule = async (rule: IPRestriction) => {
    const confirmed = await dialog.confirm({
      title: '确认删除',
      message: `确定要删除规则「${rule.name}」吗？`,
      confirmText: '删除',
      cancelText: '取消',
    });
    if (!confirmed) return;

    try {
      await api.delete(`/ip-restrictions/${rule.id}`);
      loadRules();
    } catch (error: any) {
      toast.error(error?.response?.data?.error || '删除失败');
    }
  };

  // 切换规则启用状态
  const toggleRule = async (rule: IPRestriction) => {
    try {
      await api.put(`/ip-restrictions/${rule.id}/toggle`);
      loadRules();
    } catch (error: any) {
      toast.error(error?.response?.data?.error || '操作失败');
    }
  };

  // 添加IP到列表
  const addIP = () => {
    const ip = ipInput.trim();
    if (!ip) return;
    // 简单验证IP或CIDR格式
    if (!formData.ip_list.includes(ip)) {
      setFormData({ ...formData, ip_list: [...formData.ip_list, ip] });
    }
    setIpInput('');
  };

  // 移除IP
  const removeIP = (ip: string) => {
    setFormData({ ...formData, ip_list: formData.ip_list.filter((i) => i !== ip) });
  };

  // 添加国家到列表
  const addCountry = (code: string) => {
    if (!formData.country_list.includes(code)) {
      setFormData({ ...formData, country_list: [...formData.country_list, code] });
    }
    setCountryInput('');
  };

  // 移除国家
  const removeCountry = (code: string) => {
    setFormData({ ...formData, country_list: formData.country_list.filter((c) => c !== code) });
  };

  // 获取站点名称
  const getSiteName = (siteId: number) => {
    if (siteId === 0) return '全局';
    const site = sites.find((s) => s.id === siteId);
    return site?.domain || `站点#${siteId}`;
  };

  // 获取国家名称（带代码）
  const getCountryNameWithCode = (code: string) => {
    const name = getCountryName(code);
    return name && name !== code ? `${name} (${code})` : code;
  };

  // 条件描述
  const getConditionSummary = (rule: IPRestriction) => {
    const parts: string[] = [];
    if (rule.ip_condition && rule.ip_condition !== 'none') {
      const matchText = rule.ip_condition === 'in' ? '在' : '不在';
      parts.push(`IP${matchText}列表中(${rule.ip_list?.length || 0}个)`);
    }
    if (rule.country_condition && rule.country_condition !== 'none') {
      const matchText = rule.country_condition === 'in' ? '在' : '不在';
      parts.push(`国家${matchText}列表中(${rule.country_list?.length || 0}个)`);
    }
    if (rule.path_condition && rule.path_condition !== 'none') {
      const matchText = rule.path_condition === 'in' ? '在' : '不在';
      parts.push(`路径${matchText}列表中(${rule.path_list?.length || 0}个)`);
    }
    if (rule.rate_limit_enabled) {
      parts.push(`${rule.rate_limit_window}秒内>${rule.rate_limit_requests}次`);
    }
    return parts.join(' 且 ') || '无条件';
  };

  // 格式化封禁时长
  const formatBlockDuration = (seconds: number) => {
    if (seconds === 0) return '永久';
    if (seconds < 60) return `${seconds}秒`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}分钟`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)}小时`;
    return `${Math.floor(seconds / 86400)}天`;
  };

  if (loadingEnabled || loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-gray-500">加载中...</div>
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-fade-in">
      {/* 页面标题 */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-gray-100 rounded-lg">
            <svg className="w-6 h-6 text-gray-600" viewBox="0 0 1024 1024" fill="currentColor">
              <path d="M333.811373 255.772512h60.534862V625.187784h-60.534862V255.772512z m132.896915 0h153.117593c89.021857 0 134.041482 37.770702 134.041482 113.286672 0 76.050101-45.019625 114.354934-135.058874 114.354934h-91.565339v141.773666h-60.534862V255.772512z m60.534862 51.734417v124.172773h87.953595c26.910036 0 46.545714-5.188703 58.983339-14.497846 12.41219-9.817839 18.618285-25.867208 18.618285-48.122672 0-22.230029-6.714791-37.745267-19.152416-47.05441-12.41219-9.843274-32.047868-14.497845-58.449208-14.497845h-87.953595z" />
              <path d="M506.233992 0c222.630947 0 415.350549 183.232416 426.134912 396.65596-9.283708 174.737188-44.002232 212.940282-103.596007 303.971489l-13.683931 14.243497-13.709366 14.243497-7.935663 8.24088-15.84589 16.405457a26083.963637 26083.963637 0 0 1-249.057721 253.635987l-4.578267 4.578267-1.017393 1.042828-7.274357 7.325227-1.119132 1.093697-2.136525 2.136525-0.406957 0.432391-0.890218-0.890218-3.891527-3.916962-0.712175-0.68674-4.12044-4.17131A16047.410577 16047.410577 0 0 1 221.058832 723.645957l-14.421541-15.311759-7.223487-7.706749C137.836113 607.586891 91.621052 549.722684 91.621052 396.681394 91.621052 204.775706 283.603045 0 506.233992 0zM167.086152 420.386643c0 190.506774 154.414769 344.896108 344.896108 344.896109 97.160998 0 184.911114-40.13614 247.607937-104.740574L221.796442 233.873135a343.31915 343.31915 0 0 0-54.71029 186.513508z m344.896108-344.921543c-106.266662 0-201.342005 48.071803-264.623828 123.664076l540.286367 428.627524a343.395454 343.395454 0 0 0 69.28444-207.370057c0-190.506774-154.440204-344.921543-344.921544-344.921543z" />
            </svg>
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-gray-900">IP 限制</h1>
            <p className="text-gray-500 mt-1">配置IP、国家归属地和请求速率限制规则</p>
          </div>
        </div>
        <Button onClick={openCreateModal} className="flex items-center gap-2">
          <Plus className="w-4 h-4" />
          添加规则
        </Button>
      </div>

      {/* 全局开关卡片 */}
      <Card>
        <CardContent className="py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <Shield className="w-5 h-5 text-gray-500" />
              <div>
                <div className="font-medium text-gray-900">IP 限制功能</div>
                <div className="text-sm text-gray-500">启用后，所有规则将生效</div>
              </div>
            </div>
            <button
              onClick={toggleGlobalEnabled}
              className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-colors ${
                globalEnabled ? 'bg-green-100 text-green-700' : 'bg-gray-100 text-gray-500'
              }`}
            >
              {globalEnabled ? (
                <>
                  <ToggleRight className="w-5 h-5" />
                  <span>已启用</span>
                </>
              ) : (
                <>
                  <ToggleLeft className="w-5 h-5" />
                  <span>已禁用</span>
                </>
              )}
            </button>
          </div>
        </CardContent>
      </Card>

      {/* 规则列表 */}
      <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-gray-200">
          <h3 className="font-semibold text-gray-900">限制规则列表</h3>
        </div>
        <div>
          {rules.length === 0 ? (
            <div className="text-center py-12 text-gray-500">
              <Shield className="w-12 h-12 mx-auto mb-4 opacity-30" />
              <p>暂无规则，点击上方按钮添加</p>
            </div>
          ) : (
            <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
              <table className="w-full text-xs">
                <thead className="bg-gray-50 border-b border-gray-200 sticky top-0 z-10">
                  <tr>
                    <th className="text-left px-2 py-2 font-medium text-gray-600">规则名称</th>
                    <th className="text-left px-2 py-2 font-medium text-gray-600">适用站点</th>
                    <th className="text-left px-2 py-2 font-medium text-gray-600">条件</th>
                    <th className="text-left px-2 py-2 font-medium text-gray-600">动作</th>
                    <th className="text-left px-2 py-2 font-medium text-gray-600">封禁时长</th>
                    <th className="text-left px-2 py-2 font-medium text-gray-600">规则有效期</th>
                    <th className="text-left px-2 py-2 font-medium text-gray-600">状态</th>
                    <th className="text-right px-2 py-2 font-medium text-gray-600">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-100">
                  {rules.map((rule) => (
                    <tr key={rule.id} className="hover:bg-gray-50 transition-colors">
                      <td className="px-2 py-1.5">
                        <div className="font-medium text-gray-900">{rule.name}</div>
                        {rule.description && (
                          <div className="text-gray-500 mt-0.5">{rule.description}</div>
                        )}
                      </td>
                      <td className="px-2 py-1.5">
                        <span className="inline-flex items-center gap-1 text-gray-600">
                          {rule.site_id === 0 ? (
                            <>
                              <Globe className="w-3 h-3" />
                              全局
                            </>
                          ) : (
                            <>
                              <Server className="w-3 h-3" />
                              {getSiteName(rule.site_id)}
                            </>
                          )}
                        </span>
                      </td>
                      <td className="px-2 py-1.5">
                        <span className="text-gray-600">{getConditionSummary(rule)}</span>
                      </td>
                      <td className="px-2 py-1.5">
                        <span
                          className={`px-2 py-1 rounded text-xs font-medium ${
                            rule.action === 'block'
                              ? 'bg-red-100 text-red-700'
                              : 'bg-green-100 text-green-700'
                          }`}
                        >
                          {rule.action === 'block' ? '阻断' : '允许'}
                        </span>
                      </td>
                      <td className="px-2 py-1.5 text-gray-600">
                        {rule.action === 'block' ? formatBlockDuration(rule.block_duration) : '-'}
                      </td>
                      <td className="px-2 py-1.5">
                        {rule.expires_at ? (
                          <div>
                            <div className="text-gray-900">{new Date(rule.expires_at).toLocaleString('zh-CN')}</div>
                            {new Date(rule.expires_at) < new Date() ? (
                              <div className="text-red-600 font-medium">已过期</div>
                            ) : (
                              <div className="text-gray-500">
                                剩余 {Math.ceil((new Date(rule.expires_at).getTime() - Date.now()) / 86400000)} 天
                              </div>
                            )}
                          </div>
                        ) : (
                          <span className="text-gray-500">永久有效</span>
                        )}
                      </td>
                      <td className="px-2 py-1.5">
                        <span
                          className={`px-2 py-1 rounded text-xs font-medium ${
                            rule.enabled ? 'bg-green-100 text-green-700' : 'bg-gray-100 text-gray-500'
                          }`}
                        >
                          {rule.enabled ? '启用' : '禁用'}
                        </span>
                      </td>
                      <td className="px-2 py-1.5 text-right">
                        <div className="flex items-center justify-end gap-1">
                          <button
                            onClick={() => toggleRule(rule)}
                            className="p-1 text-gray-500 hover:text-gray-700 hover:bg-gray-100 rounded"
                            title={rule.enabled ? '禁用' : '启用'}
                          >
                            {rule.enabled ? (
                              <ToggleRight className="w-4 h-4" />
                            ) : (
                              <ToggleLeft className="w-4 h-4" />
                            )}
                          </button>
                          <button
                            onClick={() => openEditModal(rule)}
                            className="p-1 text-gray-500 hover:text-gray-700 hover:bg-gray-100 rounded"
                            title="编辑"
                          >
                            <Edit className="w-4 h-4" />
                          </button>
                          <button
                            onClick={() => deleteRule(rule)}
                            className="p-1 text-red-500 hover:text-red-700 hover:bg-red-50 rounded"
                            title="删除"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* 添加/编辑规则弹窗 */}
      {showFormModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-white rounded-lg w-full max-w-2xl max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between px-6 py-4 border-b border-gray-200 sticky top-0 bg-white">
              <h2 className="text-xl font-bold text-gray-900">
                {editingRule ? '编辑规则' : '添加规则'}
              </h2>
              <button
                onClick={() => setShowFormModal(false)}
                className="p-2 text-gray-400 hover:text-gray-600 hover:bg-gray-100 rounded-lg"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="px-6 py-4 space-y-6 animate-fade-in">
              {/* 基本信息 */}
              <div className="space-y-4">
                <h3 className="font-medium text-gray-900">基本信息</h3>
                <div className="grid grid-cols-2 gap-4">
                  <div className="col-span-2">
                    <label className="block text-sm font-medium text-gray-700 mb-1">
                      规则名称 <span className="text-red-500">*</span>
                    </label>
                    <Input
                      value={formData.name}
                      onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                      placeholder="例如：封禁恶意IP段"
                    />
                  </div>
                  <div className="col-span-2">
                    <label className="block text-sm font-medium text-gray-700 mb-1">描述</label>
                    <Input
                      value={formData.description}
                      onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                      placeholder="规则用途说明（可选）"
                    />
                  </div>
                  <div>
                    <label className="block text-sm font-medium text-gray-700 mb-1">适用站点</label>
                    <select
                      value={formData.site_id}
                      onChange={(e) => setFormData({ ...formData, site_id: Number(e.target.value) })}
                      className="w-full rounded-md border border-gray-300 bg-white px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
                    >
                      <option value={0}>全局（所有站点）</option>
                      {sites.map((site) => (
                        <option key={site.id} value={site.id}>
                          {site.domain}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-sm font-medium text-gray-700 mb-1">匹配动作</label>
                    <select
                      value={formData.action}
                      onChange={(e) =>
                        setFormData({ ...formData, action: e.target.value as 'allow' | 'block' })
                      }
                      className="w-full rounded-md border border-gray-300 bg-white px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
                    >
                      <option value="block">阻断访问</option>
                      <option value="allow">允许访问</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-sm font-medium text-gray-700 mb-1">优先级</label>
                    <Input
                      type="number"
                      value={formData.priority}
                      onChange={(e) => setFormData({ ...formData, priority: Number(e.target.value) })}
                      placeholder="数字越大越优先"
                    />
                  </div>
                  {formData.action === 'block' && (
                    <div>
                      <label className="block text-sm font-medium text-gray-700 mb-1">封禁时长</label>
                      <select
                        value={formData.block_duration}
                        onChange={(e) => setFormData({ ...formData, block_duration: Number(e.target.value) })}
                        className="w-full rounded-md border border-gray-300 bg-white px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
                      >
                        <option value={60}>1分钟</option>
                        <option value={300}>5分钟</option>
                        <option value={600}>10分钟</option>
                        <option value={1800}>30分钟</option>
                        <option value={3600}>1小时</option>
                        <option value={7200}>2小时</option>
                        <option value={21600}>6小时</option>
                        <option value={43200}>12小时</option>
                        <option value={86400}>1天</option>
                        <option value={604800}>7天</option>
                        <option value={2592000}>30天</option>
                        <option value={0}>永久封禁</option>
                      </select>
                    </div>
                  )}
                  <div className="col-span-2">
                    <label className="block text-sm font-medium text-gray-700 mb-1">规则有效期</label>
                    <Input
                      type="datetime-local"
                      value={formData.expires_at}
                      onChange={(e) => setFormData({ ...formData, expires_at: e.target.value })}
                      placeholder="不设置表示永久有效"
                    />
                    <p className="text-xs text-gray-500 mt-1">留空表示规则永久有效，设置后规则将在指定时间自动失效</p>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      id="enabled"
                      checked={formData.enabled}
                      onChange={(e) => setFormData({ ...formData, enabled: e.target.checked })}
                      className="rounded border-gray-300"
                    />
                    <label htmlFor="enabled" className="text-sm text-gray-700">
                      启用此规则
                    </label>
                  </div>
                </div>
              </div>

              {/* IP条件 */}
              <div className="space-y-4 p-4 bg-gray-50 rounded-lg">
                <div className="flex items-center justify-between">
                  <h3 className="font-medium text-gray-900 flex items-center gap-2">
                    <Server className="w-4 h-4" />
                    IP 条件
                  </h3>
                  <select
                    value={formData.ip_condition}
                    onChange={(e) =>
                      setFormData({ ...formData, ip_condition: e.target.value as 'none' | 'in' | 'not_in' })
                    }
                    className="rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm"
                  >
                    <option value="none">不启用</option>
                    <option value="in">在列表中</option>
                    <option value="not_in">不在列表中</option>
                  </select>
                </div>
                {formData.ip_condition !== 'none' && (
                  <div className="space-y-3">
                    <div className="flex gap-2">
                      <Input
                        value={ipInput}
                        onChange={(e) => setIpInput(e.target.value)}
                        placeholder="输入IP或CIDR，如 192.168.1.1 或 10.0.0.0/8"
                        onKeyDown={(e) => e.key === 'Enter' && (e.preventDefault(), addIP())}
                      />
                      <Button variant="outline" onClick={addIP}>
                        添加
                      </Button>
                    </div>
                    {formData.ip_list.length > 0 && (
                      <div className="flex flex-wrap gap-2">
                        {formData.ip_list.map((ip) => (
                          <span
                            key={ip}
                            className="inline-flex items-center gap-1 px-2 py-1 bg-white border border-gray-200 rounded text-sm"
                          >
                            {ip}
                            <button
                              onClick={() => removeIP(ip)}
                              className="text-gray-400 hover:text-red-500"
                            >
                              <X className="w-3 h-3" />
                            </button>
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* 国家条件 */}
              <div className="space-y-4 p-4 bg-gray-50 rounded-lg">
                <div className="flex items-center justify-between">
                  <h3 className="font-medium text-gray-900 flex items-center gap-2">
                    <Globe className="w-4 h-4" />
                    国家/地区条件
                  </h3>
                  <select
                    value={formData.country_condition}
                    onChange={(e) =>
                      setFormData({ ...formData, country_condition: e.target.value as 'none' | 'in' | 'not_in' })
                    }
                    className="rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm"
                  >
                    <option value="none">不启用</option>
                    <option value="in">在列表中</option>
                    <option value="not_in">不在列表中</option>
                  </select>
                </div>
                {formData.country_condition !== 'none' && (
                  <div className="space-y-3">
                    <div className="flex gap-2">
                      <Input
                        value={countryInput}
                        onChange={(e) => setCountryInput(e.target.value.toUpperCase())}
                        placeholder="输入国家代码，如 CN、US"
                        onKeyDown={(e) =>
                          e.key === 'Enter' && (e.preventDefault(), addCountry(countryInput))
                        }
                      />
                      <Button variant="outline" onClick={() => addCountry(countryInput)}>
                        添加
                      </Button>
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {commonCountries.map((c) => (
                        <button
                          key={c.code}
                          onClick={() => addCountry(c.code)}
                          className={`px-2 py-1 text-xs rounded border transition-colors ${
                            formData.country_list.includes(c.code)
                              ? 'bg-gray-900 text-white border-gray-900'
                              : 'bg-white text-gray-600 border-gray-200 hover:border-gray-400'
                          }`}
                        >
                          {c.name}
                        </button>
                      ))}
                    </div>
                    {formData.country_list.length > 0 && (
                      <div className="flex flex-wrap gap-2 mt-2">
                        {formData.country_list.map((code) => (
                          <span
                            key={code}
                            className="inline-flex items-center gap-1 px-2 py-1 bg-white border border-gray-200 rounded text-sm"
                          >
                            {getCountryNameWithCode(code)}
                            <button
                              onClick={() => removeCountry(code)}
                              className="text-gray-400 hover:text-red-500"
                            >
                              <X className="w-3 h-3" />
                            </button>
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* 路径条件 */}
              <div className="space-y-4 p-4 bg-gray-50 rounded-lg">
                <div className="flex items-center justify-between">
                  <h3 className="font-medium text-gray-900 flex items-center gap-2">
                    <FileText className="w-4 h-4" />
                    路径条件
                  </h3>
                  <select
                    value={formData.path_condition}
                    onChange={(e) =>
                      setFormData({ ...formData, path_condition: e.target.value as 'none' | 'in' | 'not_in' })
                    }
                    className="rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm"
                  >
                    <option value="none">不启用</option>
                    <option value="in">在列表中</option>
                    <option value="not_in">不在列表中</option>
                  </select>
                </div>
                {formData.path_condition !== 'none' && (
                  <div className="space-y-3">
                    <div className="flex gap-2">
                      <Input
                        value={pathInput}
                        onChange={(e) => setPathInput(e.target.value)}
                        placeholder="输入路径，如 /api/* 或 /admin"
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault();
                            if (pathInput.trim() && !formData.path_list.includes(pathInput.trim())) {
                              setFormData({ ...formData, path_list: [...formData.path_list, pathInput.trim()] });
                              setPathInput('');
                            }
                          }
                        }}
                      />
                      <Button 
                        variant="outline" 
                        onClick={() => {
                          if (pathInput.trim() && !formData.path_list.includes(pathInput.trim())) {
                            setFormData({ ...formData, path_list: [...formData.path_list, pathInput.trim()] });
                            setPathInput('');
                          }
                        }}
                      >
                        添加
                      </Button>
                    </div>
                    {formData.path_list.length > 0 && (
                      <div className="flex flex-wrap gap-2">
                        {formData.path_list.map((path, idx) => (
                          <span
                            key={idx}
                            className="inline-flex items-center gap-1 px-2 py-1 bg-white border border-gray-200 rounded text-sm font-mono"
                          >
                            {path}
                            <button
                              onClick={() => setFormData({ 
                                ...formData, 
                                path_list: formData.path_list.filter((_, i) => i !== idx) 
                              })}
                              className="text-gray-400 hover:text-red-500"
                            >
                              <X className="w-3 h-3" />
                            </button>
                          </span>
                        ))}
                      </div>
                    )}
                    <p className="text-xs text-gray-500">支持通配符 * 匹配任意路径</p>
                  </div>
                )}
              </div>

              {/* 速率限制条件 */}
              <div className="space-y-4 p-4 bg-gray-50 rounded-lg">
                <div className="flex items-center justify-between">
                  <h3 className="font-medium text-gray-900 flex items-center gap-2">
                    <Clock className="w-4 h-4" />
                    速率限制条件
                  </h3>
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={formData.rate_limit_enabled}
                      onChange={(e) =>
                        setFormData({ ...formData, rate_limit_enabled: e.target.checked })
                      }
                      className="rounded border-gray-300"
                    />
                    <span className="text-sm text-gray-600">启用</span>
                  </label>
                </div>
                {formData.rate_limit_enabled && (
                  <div className="flex items-center gap-4">
                    <div className="flex items-center gap-2">
                      <Input
                        type="number"
                        value={formData.rate_limit_window}
                        onChange={(e) =>
                          setFormData({ ...formData, rate_limit_window: Number(e.target.value) })
                        }
                        className="w-20"
                      />
                      <span className="text-sm text-gray-600">秒内超过</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <Input
                        type="number"
                        value={formData.rate_limit_requests}
                        onChange={(e) =>
                          setFormData({ ...formData, rate_limit_requests: Number(e.target.value) })
                        }
                        className="w-20"
                      />
                      <span className="text-sm text-gray-600">次请求</span>
                    </div>
                  </div>
                )}
              </div>

              <div className="text-sm text-gray-500 bg-blue-50 p-3 rounded-lg">
                <strong>说明：</strong>启用的多个条件之间是"且"的关系，即所有启用的条件都满足时才会触发规则。
              </div>
            </div>

            <div className="flex justify-end gap-3 px-6 py-4 border-t border-gray-200 bg-gray-50">
              <Button variant="outline" onClick={() => setShowFormModal(false)}>
                取消
              </Button>
              <Button onClick={saveRule}>{editingRule ? '保存' : '创建'}</Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
