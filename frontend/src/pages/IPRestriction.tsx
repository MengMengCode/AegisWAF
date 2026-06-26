import { useState, useEffect } from 'react';
import { Plus, Edit, Trash2, X, Power, AlertTriangle } from 'lucide-react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { useDialog } from '../components/ui/dialogProvider';
import { useToast } from '../components/ui/toast';

interface Site {
  id: number;
  domain: string;
}

interface IPRestrictionRule {
  id: number;
  name: string;
  description: string;
  site_id: number;
  site_domain: string;
  enabled: boolean;
  priority: number;
  action: string;
  ip_condition: string;
  ip_list: string[];
  country_condition: string;
  country_list: string[];
  rate_limit_enabled: boolean;
  rate_limit_requests: number;
  rate_limit_window: number;
  path_condition: string;
  path_list: string[];
  created_at: string;
  updated_at: string;
}

interface RuleFormData {
  name: string;
  description: string;
  site_id: number;
  enabled: boolean;
  priority: number;
  action: string;
  ip_condition: string;
  ip_list: string;
  country_condition: string;
  country_list: string;
  rate_limit_enabled: boolean;
  rate_limit_requests: number;
  rate_limit_window: number;
  path_condition: string;
  path_list: string;
}

const defaultFormData: RuleFormData = {
  name: '',
  description: '',
  site_id: 0,
  enabled: true,
  priority: 0,
  action: 'block',
  ip_condition: '',
  ip_list: '',
  country_condition: '',
  country_list: '',
  rate_limit_enabled: false,
  rate_limit_requests: 100,
  rate_limit_window: 60,
  path_condition: '',
  path_list: '',
};

// 常用国家代码
const commonCountries = [
  { code: 'CN', name: '中国' },
  { code: 'US', name: '美国' },
  { code: 'JP', name: '日本' },
  { code: 'KR', name: '韩国' },
  { code: 'RU', name: '俄罗斯' },
  { code: 'DE', name: '德国' },
  { code: 'GB', name: '英国' },
  { code: 'FR', name: '法国' },
  { code: 'SG', name: '新加坡' },
  { code: 'HK', name: '香港' },
  { code: 'TW', name: '台湾' },
  { code: 'IN', name: '印度' },
  { code: 'AU', name: '澳大利亚' },
  { code: 'CA', name: '加拿大' },
  { code: 'BR', name: '巴西' },
];

export default function IPRestriction() {
  const dialog = useDialog();
  const toast = useToast();
  const [enabled, setEnabled] = useState(false);
  const [rules, setRules] = useState<IPRestrictionRule[]>([]);
  const [sites, setSites] = useState<Site[]>([]);
  const [loading, setLoading] = useState(true);
  const [showFormModal, setShowFormModal] = useState(false);
  const [editingRule, setEditingRule] = useState<IPRestrictionRule | null>(null);
  const [formData, setFormData] = useState<RuleFormData>(defaultFormData);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    setLoading(true);
    try {
      const [enabledRes, rulesRes, sitesRes] = await Promise.all([
        api.get<any, { enabled: boolean }>('/ip-restriction/enabled'),
        api.get<any, { data: IPRestrictionRule[] }>('/ip-restriction/rules'),
        api.get<any, { data: Site[] }>('/sites'),
      ]);
      setEnabled(enabledRes.enabled);
      setRules(rulesRes.data || []);
      setSites(sitesRes.data || []);
    } catch (error) {
      console.error('加载数据失败:', error);
    } finally {
      setLoading(false);
    }
  };

  const toggleGlobalEnabled = async () => {
    try {
      const res = await api.put<any, { enabled: boolean }>('/ip-restriction/enabled', { enabled: !enabled });
      setEnabled(res.enabled);
    } catch (error: any) {
      toast.error(error?.response?.data?.error || '操作失败');
    }
  };

  const openCreateModal = () => {
    setEditingRule(null);
    setFormData(defaultFormData);
    setShowFormModal(true);
  };

  const openEditModal = (rule: IPRestrictionRule) => {
    setEditingRule(rule);
    setFormData({
      name: rule.name,
      description: rule.description,
      site_id: rule.site_id,
      enabled: rule.enabled,
      priority: rule.priority,
      action: rule.action,
      ip_condition: rule.ip_condition,
      ip_list: (rule.ip_list || []).join('\n'),
      country_condition: rule.country_condition,
      country_list: (rule.country_list || []).join(','),
      rate_limit_enabled: rule.rate_limit_enabled,
      rate_limit_requests: rule.rate_limit_requests,
      rate_limit_window: rule.rate_limit_window,
      path_condition: rule.path_condition,
      path_list: (rule.path_list || []).join('\n'),
    });
    setShowFormModal(true);
  };

  const handleSubmit = async () => {
    if (!formData.name.trim()) {
      toast.warning('请输入规则名称');
      return;
    }

    // 至少需要一个条件
    const hasIPCondition = formData.ip_condition && formData.ip_list.trim();
    const hasCountryCondition = formData.country_condition && formData.country_list.trim();
    const hasRateLimit = formData.rate_limit_enabled && formData.rate_limit_requests > 0;
    const hasPathCondition = formData.path_condition && formData.path_list.trim();

    if (!hasIPCondition && !hasCountryCondition && !hasRateLimit && !hasPathCondition) {
      toast.warning('请至少设置一个限制条件（IP、国家、速率限制或路径）');
      return;
    }

    setSaving(true);
    try {
      const payload = {
        name: formData.name.trim(),
        description: formData.description.trim(),
        site_id: formData.site_id,
        enabled: formData.enabled,
        priority: formData.priority,
        action: formData.action,
        ip_condition: formData.ip_condition,
        ip_list: formData.ip_list.split('\n').map(s => s.trim()).filter(Boolean),
        country_condition: formData.country_condition,
        country_list: formData.country_list.split(',').map(s => s.trim().toUpperCase()).filter(Boolean),
        rate_limit_enabled: formData.rate_limit_enabled,
        rate_limit_requests: formData.rate_limit_requests,
        rate_limit_window: formData.rate_limit_window,
        path_condition: formData.path_condition,
        path_list: formData.path_list.split('\n').map(s => s.trim()).filter(Boolean),
      };

      if (editingRule) {
        await api.put(`/ip-restriction/rules/${editingRule.id}`, payload);
      } else {
        await api.post('/ip-restriction/rules', payload);
      }

      setShowFormModal(false);
      await loadData();
      toast.success(editingRule ? '规则已更新' : '规则已创建');
    } catch (error: any) {
      toast.error(error?.response?.data?.error || '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const toggleRule = async (rule: IPRestrictionRule) => {
    try {
      await api.put(`/ip-restriction/rules/${rule.id}/toggle`);
      setRules(prev => prev.map(r => r.id === rule.id ? { ...r, enabled: !r.enabled } : r));
    } catch (error: any) {
      toast.error(error?.response?.data?.error || '操作失败');
    }
  };

  const deleteRule = async (rule: IPRestrictionRule) => {
    const confirmed = await dialog.confirm({
      title: '确认删除',
      message: `确定要删除规则「${rule.name}」吗？`,
    });
    if (!confirmed) return;

    try {
      await api.delete(`/ip-restriction/rules/${rule.id}`);
      setRules(prev => prev.filter(r => r.id !== rule.id));
    } catch (error: any) {
      toast.error(error?.response?.data?.error || '删除失败');
    }
  };

  const getActionBadge = (action: string) => {
    const styles: Record<string, string> = {
      block: 'bg-red-100 text-red-700',
      allow: 'bg-green-100 text-green-700',
      log: 'bg-blue-100 text-blue-700',
    };
    const labels: Record<string, string> = {
      block: '拦截',
      allow: '放行',
      log: '仅记录',
    };
    return <span className={`px-2 py-1 rounded text-xs font-medium ${styles[action] || 'bg-gray-100 text-gray-700'}`}>{labels[action] || action}</span>;
  };

  const getConditionSummary = (rule: IPRestrictionRule) => {
    const parts: string[] = [];
    if (rule.ip_condition && rule.ip_list?.length > 0) {
      const condLabel = rule.ip_condition === 'in' ? '在' : '不在';
      parts.push(`IP${condLabel}[${rule.ip_list.length}个]`);
    }
    if (rule.country_condition && rule.country_list?.length > 0) {
      const condLabel = rule.country_condition === 'in' ? '在' : '不在';
      parts.push(`国家${condLabel}[${rule.country_list.join(',')}]`);
    }
    if (rule.rate_limit_enabled && rule.rate_limit_requests > 0) {
      parts.push(`速率>${rule.rate_limit_requests}次/${rule.rate_limit_window}秒`);
    }
    if (rule.path_condition && rule.path_list?.length > 0) {
      const condLabel = rule.path_condition === 'in' ? '在' : '不在';
      parts.push(`路径${condLabel}[${rule.path_list.length}个]`);
    }
    return parts.length > 0 ? parts.join(' + ') : '无条件';
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-gray-900"></div>
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-fade-in">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-gray-900">IP限制</h1>
          <p className="text-gray-500 mt-1 text-sm">管理IP访问限制规则，支持IP/IP段、国家归属地、请求速率限制</p>
        </div>
      </div>

      {/* 全局开关 */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${enabled ? 'bg-green-100' : 'bg-gray-100'}`}>
                <Power className={`w-5 h-5 ${enabled ? 'text-green-600' : 'text-gray-400'}`} />
              </div>
              <div>
                <CardTitle className="text-lg">功能开关</CardTitle>
                <p className="text-sm text-gray-500 mt-0.5">
                  {enabled ? 'IP限制功能已启用，规则正在生效' : 'IP限制功能已关闭，所有规则暂停生效'}
                </p>
              </div>
            </div>
            <Button
              variant={enabled ? 'outline' : 'default'}
              onClick={toggleGlobalEnabled}
              className="min-w-[100px]"
            >
              {enabled ? '关闭' : '启用'}
            </Button>
          </div>
        </CardHeader>
      </Card>

      {/* 规则列表 */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between">
            <CardTitle>限制规则</CardTitle>
            <Button onClick={openCreateModal} className="flex items-center gap-1">
              <Plus className="w-4 h-4" />
              添加规则
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {!enabled && (
            <div className="flex items-center gap-2 mb-4 p-3 bg-yellow-50 border border-yellow-200 rounded-lg">
              <AlertTriangle className="w-4 h-4 text-yellow-600" />
              <span className="text-sm text-yellow-700">功能已关闭，以下规则暂不生效</span>
            </div>
          )}

          {rules.length === 0 ? (
            <div className="text-center py-12 text-gray-500">
              <p>暂无限制规则</p>
              <p className="text-sm mt-1">点击"添加规则"创建第一条规则</p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="border-b text-left">
                    <th className="pb-3 font-medium text-gray-600">状态</th>
                    <th className="pb-3 font-medium text-gray-600">名称</th>
                    <th className="pb-3 font-medium text-gray-600">作用域</th>
                    <th className="pb-3 font-medium text-gray-600">条件</th>
                    <th className="pb-3 font-medium text-gray-600">动作</th>
                    <th className="pb-3 font-medium text-gray-600">优先级</th>
                    <th className="pb-3 font-medium text-gray-600 text-right">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((rule) => (
                    <tr key={rule.id} className="border-b last:border-b-0 hover:bg-gray-50">
                      <td className="py-3">
                        <button
                          onClick={() => toggleRule(rule)}
                          className={`w-10 h-6 rounded-full transition-colors relative ${rule.enabled ? 'bg-green-500' : 'bg-gray-300'}`}
                        >
                          <span className={`absolute top-1 w-4 h-4 rounded-full bg-white shadow transition-transform ${rule.enabled ? 'left-5' : 'left-1'}`} />
                        </button>
                      </td>
                      <td className="py-3">
                        <div>
                          <span className="font-medium">{rule.name}</span>
                          {rule.description && (
                            <p className="text-xs text-gray-500 mt-0.5">{rule.description}</p>
                          )}
                        </div>
                      </td>
                      <td className="py-3">
                        <span className="text-sm">{rule.site_domain}</span>
                      </td>
                      <td className="py-3">
                        <span className="text-sm text-gray-600">{getConditionSummary(rule)}</span>
                      </td>
                      <td className="py-3">{getActionBadge(rule.action)}</td>
                      <td className="py-3">
                        <span className="text-sm">{rule.priority}</span>
                      </td>
                      <td className="py-3">
                        <div className="flex items-center justify-end gap-1">
                          <button
                            onClick={() => openEditModal(rule)}
                            className="p-1.5 text-gray-500 hover:text-blue-600 hover:bg-blue-50 rounded"
                            title="编辑"
                          >
                            <Edit className="w-4 h-4" />
                          </button>
                          <button
                            onClick={() => deleteRule(rule)}
                            className="p-1.5 text-gray-500 hover:text-red-600 hover:bg-red-50 rounded"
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
        </CardContent>
      </Card>

      {/* 添加/编辑规则弹窗 */}
      {showFormModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-white rounded-lg w-full max-w-2xl max-h-[90vh] flex flex-col">
            <div className="flex items-center justify-between px-6 py-4 border-b border-gray-200">
              <h2 className="text-xl font-bold text-gray-900">
                {editingRule ? '编辑规则' : '添加规则'}
              </h2>
              <button
                onClick={() => setShowFormModal(false)}
                className="p-2 text-gray-400 hover:text-gray-600 hover:bg-gray-100 rounded-lg transition-colors"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto px-6 py-4 space-y-5">
              {/* 基本信息 */}
              <div className="grid grid-cols-2 gap-4">
                <div className="col-span-2">
                  <label className="block text-sm font-medium text-gray-700 mb-1">规则名称 <span className="text-red-500">*</span></label>
                  <Input
                    value={formData.name}
                    onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                    placeholder="如：封禁恶意IP段"
                  />
                </div>
                <div className="col-span-2">
                  <label className="block text-sm font-medium text-gray-700 mb-1">描述</label>
                  <Input
                    value={formData.description}
                    onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                    placeholder="可选，描述规则用途"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">作用域</label>
                  <select
                    value={formData.site_id}
                    onChange={(e) => setFormData({ ...formData, site_id: parseInt(e.target.value) })}
                    className="w-full h-10 px-3 rounded-md border border-gray-300 bg-white text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
                  >
                    <option value={0}>全局（所有站点）</option>
                    {sites.map((site) => (
                      <option key={site.id} value={site.id}>{site.domain}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">动作</label>
                  <select
                    value={formData.action}
                    onChange={(e) => setFormData({ ...formData, action: e.target.value })}
                    className="w-full h-10 px-3 rounded-md border border-gray-300 bg-white text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
                  >
                    <option value="block">拦截请求</option>
                    <option value="allow">放行请求</option>
                    <option value="log">仅记录（不阻断）</option>
                  </select>
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">优先级</label>
                  <Input
                    type="number"
                    value={formData.priority}
                    onChange={(e) => setFormData({ ...formData, priority: parseInt(e.target.value) || 0 })}
                    placeholder="数值越大优先级越高"
                  />
                </div>
                <div className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    id="enabled"
                    checked={formData.enabled}
                    onChange={(e) => setFormData({ ...formData, enabled: e.target.checked })}
                    className="w-4 h-4 rounded border-gray-300"
                  />
                  <label htmlFor="enabled" className="text-sm text-gray-700">启用规则</label>
                </div>
              </div>

              <hr className="border-gray-200" />

              {/* IP条件 */}
              <div>
                <label className="block text-sm font-medium text-gray-700 mb-2">IP 条件</label>
                <div className="flex gap-3 mb-2">
                  <label className="flex items-center gap-2">
                    <input
                      type="radio"
                      name="ip_condition"
                      checked={formData.ip_condition === ''}
                      onChange={() => setFormData({ ...formData, ip_condition: '' })}
                      className="w-4 h-4"
                    />
                    <span className="text-sm">不限制</span>
                  </label>
                  <label className="flex items-center gap-2">
                    <input
                      type="radio"
                      name="ip_condition"
                      checked={formData.ip_condition === 'in'}
                      onChange={() => setFormData({ ...formData, ip_condition: 'in' })}
                      className="w-4 h-4"
                    />
                    <span className="text-sm">在以下IP中</span>
                  </label>
                  <label className="flex items-center gap-2">
                    <input
                      type="radio"
                      name="ip_condition"
                      checked={formData.ip_condition === 'not_in'}
                      onChange={() => setFormData({ ...formData, ip_condition: 'not_in' })}
                      className="w-4 h-4"
                    />
                    <span className="text-sm">不在以下IP中</span>
                  </label>
                </div>
                {formData.ip_condition && (
                  <textarea
                    value={formData.ip_list}
                    onChange={(e) => setFormData({ ...formData, ip_list: e.target.value })}
                    placeholder="每行一个IP或CIDR，如：&#10;192.168.1.100&#10;10.0.0.0/8"
                    className="w-full h-24 px-3 py-2 rounded-md border border-gray-300 bg-white text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
                  />
                )}
              </div>

              {/* 国家条件 */}
              <div>
                <label className="block text-sm font-medium text-gray-700 mb-2">国家/地区 条件</label>
                <div className="flex gap-3 mb-2">
                  <label className="flex items-center gap-2">
                    <input
                      type="radio"
                      name="country_condition"
                      checked={formData.country_condition === ''}
                      onChange={() => setFormData({ ...formData, country_condition: '' })}
                      className="w-4 h-4"
                    />
                    <span className="text-sm">不限制</span>
                  </label>
                  <label className="flex items-center gap-2">
                    <input
                      type="radio"
                      name="country_condition"
                      checked={formData.country_condition === 'in'}
                      onChange={() => setFormData({ ...formData, country_condition: 'in' })}
                      className="w-4 h-4"
                    />
                    <span className="text-sm">在以下国家</span>
                  </label>
                  <label className="flex items-center gap-2">
                    <input
                      type="radio"
                      name="country_condition"
                      checked={formData.country_condition === 'not_in'}
                      onChange={() => setFormData({ ...formData, country_condition: 'not_in' })}
                      className="w-4 h-4"
                    />
                    <span className="text-sm">不在以下国家</span>
                  </label>
                </div>
                {formData.country_condition && (
                  <>
                    <Input
                      value={formData.country_list}
                      onChange={(e) => setFormData({ ...formData, country_list: e.target.value })}
                      placeholder="国家代码，逗号分隔，如：CN,US,JP"
                    />
                    <div className="mt-2 flex flex-wrap gap-1">
                      {commonCountries.map((c) => (
                        <button
                          key={c.code}
                          type="button"
                          onClick={() => {
                            const list = formData.country_list.split(',').map(s => s.trim().toUpperCase()).filter(Boolean);
                            if (!list.includes(c.code)) {
                              list.push(c.code);
                              setFormData({ ...formData, country_list: list.join(',') });
                            }
                          }}
                          className="px-2 py-0.5 text-xs bg-gray-100 hover:bg-gray-200 rounded"
                        >
                          {c.name}({c.code})
                        </button>
                      ))}
                    </div>
                  </>
                )}
              </div>

              {/* 速率限制 */}
              <div>
                <label className="flex items-center gap-2 text-sm font-medium text-gray-700 mb-2">
                  <input
                    type="checkbox"
                    checked={formData.rate_limit_enabled}
                    onChange={(e) => setFormData({ ...formData, rate_limit_enabled: e.target.checked })}
                    className="w-4 h-4 rounded border-gray-300"
                  />
                  启用速率限制
                </label>
                {formData.rate_limit_enabled && (
                  <div className="flex items-center gap-2 ml-6">
                    <span className="text-sm text-gray-600">在</span>
                    <Input
                      type="number"
                      value={formData.rate_limit_window}
                      onChange={(e) => setFormData({ ...formData, rate_limit_window: parseInt(e.target.value) || 60 })}
                      className="w-20"
                    />
                    <span className="text-sm text-gray-600">秒内超过</span>
                    <Input
                      type="number"
                      value={formData.rate_limit_requests}
                      onChange={(e) => setFormData({ ...formData, rate_limit_requests: parseInt(e.target.value) || 0 })}
                      className="w-20"
                    />
                    <span className="text-sm text-gray-600">次请求时触发</span>
                  </div>
                )}
              </div>

              {/* 路径条件 */}
              <div>
                <label className="block text-sm font-medium text-gray-700 mb-2">路径 条件（可选）</label>
                <div className="flex gap-3 mb-2">
                  <label className="flex items-center gap-2">
                    <input
                      type="radio"
                      name="path_condition"
                      checked={formData.path_condition === ''}
                      onChange={() => setFormData({ ...formData, path_condition: '' })}
                      className="w-4 h-4"
                    />
                    <span className="text-sm">不限制</span>
                  </label>
                  <label className="flex items-center gap-2">
                    <input
                      type="radio"
                      name="path_condition"
                      checked={formData.path_condition === 'in'}
                      onChange={() => setFormData({ ...formData, path_condition: 'in' })}
                      className="w-4 h-4"
                    />
                    <span className="text-sm">在以下路径</span>
                  </label>
                  <label className="flex items-center gap-2">
                    <input
                      type="radio"
                      name="path_condition"
                      checked={formData.path_condition === 'not_in'}
                      onChange={() => setFormData({ ...formData, path_condition: 'not_in' })}
                      className="w-4 h-4"
                    />
                    <span className="text-sm">不在以下路径</span>
                  </label>
                </div>
                {formData.path_condition && (
                  <textarea
                    value={formData.path_list}
                    onChange={(e) => setFormData({ ...formData, path_list: e.target.value })}
                    placeholder="每行一个路径前缀，如：&#10;/api/&#10;/admin/"
                    className="w-full h-20 px-3 py-2 rounded-md border border-gray-300 bg-white text-sm focus:outline-none focus:ring-2 focus:ring-gray-900"
                  />
                )}
              </div>
            </div>

            <div className="px-6 py-4 border-t border-gray-200 bg-gray-50 flex justify-end gap-2">
              <Button variant="outline" onClick={() => setShowFormModal(false)} disabled={saving}>
                取消
              </Button>
              <Button onClick={handleSubmit} disabled={saving}>
                {saving ? '保存中...' : (editingRule ? '更新' : '创建')}
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
