import { useState, useEffect, FormEvent } from 'react';
import { Plus, Edit, Trash2, X, ShieldCheck } from 'lucide-react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { useDialog } from '../components/ui/dialogProvider';
import { useToast } from '../components/ui/toast';

interface WhitelistRule {
  id: number;
  site_id: number;
  name: string;
  type: string;
  pattern: string;
  pattern_type: string;
  enabled: boolean;
  description: string;
  created_at: string;
  updated_at: string;
}

interface FormData {
  name: string;
  type: string;
  pattern: string;
  pattern_type: string;
  site_id: number;
  description: string;
  enabled: boolean;
}

export default function WhitelistRules() {
  const dialog = useDialog();
  const toast = useToast();
  const [rules, setRules] = useState<WhitelistRule[]>([]);
  const [showFormModal, setShowFormModal] = useState(false);
  const [editingRule, setEditingRule] = useState<WhitelistRule | null>(null);
  const [formData, setFormData] = useState<FormData>({
    name: '',
    type: 'path',
    pattern: '',
    pattern_type: 'prefix',
    site_id: 0,
    description: '',
    enabled: true,
  });

  useEffect(() => {
    loadRules();
  }, []);

  const loadRules = async () => {
    try {
      const response = await api.get<any, WhitelistRule[]>('/whitelist-rules');
      setRules(Array.isArray(response) ? response : []);
    } catch (error) {
      console.error('加载白名单规则失败:', error);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      if (editingRule) {
        await api.put(`/whitelist-rules/${editingRule.id}`, formData);
      } else {
        await api.post('/whitelist-rules', formData);
      }
      setShowFormModal(false);
      setEditingRule(null);
      resetForm();
      loadRules();
    } catch (error: any) {
      console.error('保存规则失败:', error);
      toast.error('保存失败：' + (error.response?.data?.error || '未知错误'));
    }
  };

  const handleEdit = (rule: WhitelistRule) => {
    setEditingRule(rule);
    setFormData({
      name: rule.name,
      type: rule.type,
      pattern: rule.pattern,
      pattern_type: rule.pattern_type,
      site_id: rule.site_id,
      description: rule.description,
      enabled: rule.enabled,
    });
    setShowFormModal(true);
  };

  const handleDelete = async (id: number) => {
    const ok = await dialog.confirm({
      title: '确认删除',
      message: '确定要删除此白名单规则吗？',
      danger: true,
      confirmText: '删除',
    });
    if (!ok) return;
    try {
      await api.delete(`/whitelist-rules/${id}`);
      loadRules();
    } catch (error) {
      console.error('删除规则失败:', error);
    }
  };

  const handleToggle = async (id: number) => {
    try {
      await api.put(`/whitelist-rules/${id}/toggle`);
      loadRules();
    } catch (error) {
      console.error('切换状态失败:', error);
    }
  };

  const resetForm = () => {
    setFormData({
      name: '',
      type: 'path',
      pattern: '',
      pattern_type: 'prefix',
      site_id: 0,
      description: '',
      enabled: true,
    });
  };

  const getTypeBadge = (type: string) => {
    const styles: Record<string, string> = {
      path: 'bg-blue-100 text-blue-700',
      ua: 'bg-purple-100 text-purple-700',
      content_type: 'bg-green-100 text-green-700',
      method: 'bg-orange-100 text-orange-700',
      param: 'bg-yellow-100 text-yellow-700',
    };
    const labels: Record<string, string> = {
      path: '路径',
      ua: 'User-Agent',
      content_type: 'Content-Type',
      method: 'HTTP方法',
      param: '参数名',
    };
    return <span className={`px-2 py-1 rounded text-xs font-medium ${styles[type] || 'bg-gray-100 text-gray-700'}`}>{labels[type] || type}</span>;
  };

  const getPatternTypeBadge = (type: string) => {
    const labels: Record<string, string> = {
      exact: '精确匹配',
      prefix: '前缀匹配',
      suffix: '后缀匹配',
      contains: '包含匹配',
      regex: '正则表达式',
    };
    return <span className="px-2 py-1 bg-gray-100 text-gray-600 rounded text-xs">{labels[type] || type}</span>;
  };

  const ToggleSwitch = ({ checked, onClick, title }: { checked: boolean; onClick: () => void; title?: string }) => (
    <button
      type="button"
      onClick={onClick}
      title={title}
      aria-pressed={checked}
      className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors ${
        checked ? 'bg-gray-900' : 'bg-gray-200'
      }`}
    >
      <span
        className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform ${
          checked ? 'translate-x-5' : 'translate-x-1'
        }`}
      />
    </button>
  );

  return (
    <div className="space-y-6 animate-fade-in">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-gray-900">规则白名单</h1>
          <p className="text-gray-500 mt-1 text-sm">配置放行规则，匹配的请求将跳过WAF检测，避免误报</p>
        </div>
        <Button onClick={() => { resetForm(); setEditingRule(null); setShowFormModal(true); }} className="flex items-center gap-2">
          <Plus className="w-4 h-4" />
          添加规则
        </Button>
      </div>

      {/* 规则表格 */}
      <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
          <table className="w-full text-xs">
            <thead className="bg-gray-50 border-b border-gray-200 sticky top-0 z-10">
              <tr>
                <th className="px-2 py-2 text-left font-medium text-gray-600">状态</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">规则名称</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">匹配类型</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">匹配模式</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">匹配内容</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">适用范围</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {rules.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-2 py-8 text-center text-gray-500">
                    <div className="flex flex-col items-center gap-2">
                      <ShieldCheck className="w-12 h-12 text-gray-300" />
                      <p>暂无白名单规则</p>
                      <p className="text-xs text-gray-400">添加白名单规则可以避免正常请求被误拦截</p>
                    </div>
                  </td>
                </tr>
              ) : (
                rules.map((rule) => (
                  <tr key={rule.id} className="hover:bg-gray-50 transition-colors">
                    <td className="px-2 py-1.5">
                      <ToggleSwitch
                        checked={rule.enabled}
                        onClick={() => handleToggle(rule.id)}
                        title={rule.enabled ? '已启用，点击禁用' : '已禁用，点击启用'}
                      />
                    </td>
                    <td className="px-2 py-1.5">
                      <div className="flex items-center gap-2">
                        <div>
                          <div className="font-medium text-gray-900">{rule.name}</div>
                          {rule.description && (
                            <p className="text-xs text-gray-500 mt-0.5 truncate max-w-[200px]" title={rule.description}>{rule.description}</p>
                          )}
                        </div>
                      </div>
                    </td>
                    <td className="px-2 py-1.5 whitespace-nowrap">{getTypeBadge(rule.type)}</td>
                    <td className="px-2 py-1.5 whitespace-nowrap">{getPatternTypeBadge(rule.pattern_type)}</td>
                    <td className="px-2 py-1.5">
                      <code className="px-1.5 py-0.5 bg-gray-100 text-gray-700 rounded text-xs font-mono max-w-[200px] truncate block" title={rule.pattern}>
                        {rule.pattern}
                      </code>
                    </td>
                    <td className="px-2 py-1.5 text-gray-600 whitespace-nowrap">
                      {rule.site_id === 0 ? (
                        <span className="px-1.5 py-0.5 bg-blue-100 text-blue-700 rounded text-xs font-medium">全局</span>
                      ) : (
                        <span className="px-1.5 py-0.5 bg-gray-100 text-gray-600 rounded text-xs">站点 #{rule.site_id}</span>
                      )}
                    </td>
                    <td className="px-2 py-1.5">
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => handleEdit(rule)}
                          className="p-1 text-gray-400 hover:text-blue-600 hover:bg-blue-50 rounded transition-colors"
                          title="编辑"
                        >
                          <Edit className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDelete(rule.id)}
                          className="p-1 text-gray-400 hover:text-red-600 hover:bg-red-50 rounded transition-colors"
                          title="删除"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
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

      {/* 添加/编辑表单弹窗 */}
      {showFormModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-white rounded-lg w-full max-w-lg">
            <div className="flex items-center justify-between px-6 py-4 border-b border-gray-200">
              <h2 className="text-xl font-bold text-gray-900">
                {editingRule ? '编辑白名单规则' : '添加白名单规则'}
              </h2>
              <button
                type="button"
                onClick={() => { setShowFormModal(false); setEditingRule(null); }}
                className="p-2 text-gray-400 hover:text-gray-600 hover:bg-gray-100 rounded-lg transition-colors"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleSubmit} className="p-6 space-y-4">
              <div>
                <label className="block text-sm font-medium text-gray-700 mb-1">规则名称 *</label>
                <Input
                  value={formData.name}
                  onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                  placeholder="如：放行登录接口"
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">匹配类型 *</label>
                  <select
                    value={formData.type}
                    onChange={(e) => setFormData({ ...formData, type: e.target.value })}
                    className="w-full px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-black"
                    required
                  >
                    <option value="path">路径 (Path)</option>
                    <option value="ua">User-Agent</option>
                    <option value="content_type">Content-Type</option>
                    <option value="method">HTTP方法</option>
                    <option value="param">参数名</option>
                  </select>
                </div>

                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">匹配模式 *</label>
                  <select
                    value={formData.pattern_type}
                    onChange={(e) => setFormData({ ...formData, pattern_type: e.target.value })}
                    className="w-full px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-black"
                    required
                  >
                    <option value="prefix">前缀匹配</option>
                    <option value="suffix">后缀匹配</option>
                    <option value="contains">包含匹配</option>
                    <option value="exact">精确匹配</option>
                    <option value="regex">正则表达式</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-sm font-medium text-gray-700 mb-1">匹配内容 *</label>
                <Input
                  value={formData.pattern}
                  onChange={(e) => setFormData({ ...formData, pattern: e.target.value })}
                  placeholder={formData.type === 'path' ? '如：/api/login' : '输入匹配内容'}
                  required
                />
                <p className="text-xs text-gray-500 mt-1">
                  {formData.type === 'path' && '匹配请求路径，如 /api/login、/api/user'}
                  {formData.type === 'ua' && '匹配 User-Agent 头，如 Googlebot'}
                  {formData.type === 'content_type' && '匹配 Content-Type，如 application/json'}
                  {formData.type === 'method' && '匹配 HTTP 方法，如 GET、POST'}
                  {formData.type === 'param' && '匹配 URL 参数名'}
                </p>
              </div>

              <div>
                <label className="block text-sm font-medium text-gray-700 mb-1">适用范围</label>
                <select
                  value={formData.site_id}
                  onChange={(e) => setFormData({ ...formData, site_id: Number(e.target.value) })}
                  className="w-full px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-black"
                >
                  <option value={0}>全局（所有站点）</option>
                </select>
              </div>

              <div>
                <label className="block text-sm font-medium text-gray-700 mb-1">描述</label>
                <Input
                  value={formData.description}
                  onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                  placeholder="可选，描述该规则的用途"
                />
              </div>

              <div className="flex items-center justify-between">
                <div>
                  <div className="text-sm font-medium text-gray-700">启用此规则</div>
                  <div className="text-xs text-gray-500 mt-0.5">关闭后规则将不会生效</div>
                </div>
                <ToggleSwitch
                  checked={formData.enabled}
                  onClick={() => setFormData({ ...formData, enabled: !formData.enabled })}
                  title={formData.enabled ? '已启用' : '已禁用'}
                />
              </div>

              <div className="flex justify-end gap-3 pt-4 border-t border-gray-200">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => { setShowFormModal(false); setEditingRule(null); }}
                >
                  取消
                </Button>
                <Button type="submit">
                  {editingRule ? '保存修改' : '添加规则'}
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
