import { useState, useEffect, FormEvent } from 'react';
import { Plus, Edit, Trash2, Globe, AlertCircle, ShieldCheck, RefreshCw } from 'lucide-react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import Loading from '../components/Loading';
import { useDialog } from '../components/ui/dialogProvider';
import { useToast } from '../components/ui/toast';

interface Site {
  id: number;
  domain: string;
  extra_domains?: string;
  upstream_url: string;
  status: string;
  protection_enabled: boolean;
  ssl_enabled: boolean;
  ssl_ready?: boolean;
  ssl_cert_id?: number;
  acme_email?: string;
  dns_status?: string;
  ai_context?: string; // 站点预设词：AI审计时的上下文描述
}

interface SSLIssueTask {
  id: number;
  site_id: number;
  domain: string;
  acme_email: string;
  status: 'pending' | 'running' | 'success' | 'failed' | string;
  message: string;
  created_at?: string;
  updated_at?: string;
}

interface SiteCertificate {
  id: number;
  site_id: number;
  domain: string;
  type: 'acme' | 'manual' | string;
  acme_email?: string;
  not_after?: string;
  issuer?: string;
  status: 'pending' | 'running' | 'success' | 'failed' | string;
  message?: string;
  created_at?: string;
}

interface CertInfo {
  ssl_enabled: boolean;
  cert_source?: string;
  not_after?: string;
  issuer?: string;
  status?: string;
}

interface SiteFormData {
  domain: string;
  upstream_url: string;
  extra_domains_text: string;
  ai_context: string; // 站点预设词
}

export default function Sites() {
  const dialog = useDialog();
  const toast = useToast();
  const [sites, setSites] = useState<Site[]>([]);
  const [certInfo, setCertInfo] = useState<Record<number, CertInfo>>({});
  const [toggling, setToggling] = useState<Record<string, boolean>>({});
  const [showModal, setShowModal] = useState(false);
  const [editingSite, setEditingSite] = useState<Site | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [formData, setFormData] = useState<SiteFormData>({
    domain: '',
    upstream_url: '',
    extra_domains_text: '',
  });

  const openAddModal = () => {
    setEditingSite(null);
    setFormData({
      domain: '',
      upstream_url: '',
      extra_domains_text: '',
      ai_context: '',
    });
    setShowModal(true);
  };

  const closeSiteModal = () => {
    setShowModal(false);
    setEditingSite(null);
    setFormData({
      domain: '',
      upstream_url: '',
      extra_domains_text: '',
      ai_context: '',
    });
  };

  // ACME account selection modal (legacy enable flow)
  const [acmeAccounts, setAcmeAccounts] = useState<string[]>([]);

  // Enable SSL by selecting certificate
  const [showEnableCertModal, setShowEnableCertModal] = useState(false);
  const [enableCertSite, setEnableCertSite] = useState<Site | null>(null);
  const [enableCerts, setEnableCerts] = useState<SiteCertificate[]>([]);
  const [enableSelectedCertId, setEnableSelectedCertId] = useState<number | ''>('');
  const [loadingEnableCerts, setLoadingEnableCerts] = useState(false);

  useEffect(() => {
    loadSites();
    loadAcmeAccounts();
  }, []);


  const loadAcmeAccounts = async () => {
    try {
      const res = await api.get<any, { acme_accounts?: string[] }>('/system/settings');
      setAcmeAccounts(Array.isArray(res.acme_accounts) ? res.acme_accounts : []);
    } catch {
      setAcmeAccounts([]);
    }
  };

  const loadSites = async () => {
    try {
      const response = await api.get<any, Site[]>('/sites');
      const sitesList = Array.isArray(response) ? response : [];
      setSites(sitesList);
      // Load cert info for SSL-enabled sites
      const certInfoMap: Record<number, CertInfo> = {};
      await Promise.all(
        sitesList
          .filter((s) => s.ssl_enabled)
          .map(async (s) => {
            try {
              const info = await api.get<any, CertInfo>(`/sites/${s.id}/cert-info`);
              certInfoMap[s.id] = info;
            } catch (e) {
              certInfoMap[s.id] = { ssl_enabled: true, status: 'error' };
            }
          })
      );
      setCertInfo(certInfoMap);
    } catch (error) {
      console.error('加载站点失败:', error);
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await loadSites();
    } finally {
      setRefreshing(false);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const main = (formData.domain || '').toLowerCase().trim();
      const extraDomains = Array.from(
        new Set(
          (formData.extra_domains_text || '')
            .split('\n')
            .map((x) => x.toLowerCase().trim())
            .filter((x) => !!x && x !== main)
        )
      );

      const payload = {
        domain: formData.domain,
        extra_domains: JSON.stringify(extraDomains),
        upstream_url: formData.upstream_url,
        ai_context: formData.ai_context,
      };

      if (editingSite) {
        await api.put(`/sites/${editingSite.id}`, payload);
      } else {
        await api.post('/sites', payload);
      }
      setShowModal(false);
      setEditingSite(null);
      setFormData({
        domain: '',
        upstream_url: '',
        extra_domains_text: '',
        ai_context: '',
      });
      loadSites();
    } catch (error: any) {
      console.error('保存站点失败:', error);
      toast.error('保存失败：' + (error.response?.data?.error || '未知错误'));
    }
  };

  const handleEdit = (site: Site) => {
    setEditingSite(site);
    try {
      const extra = site.extra_domains ? JSON.parse(site.extra_domains) : [];
      setFormData({
        domain: site.domain || '',
        upstream_url: site.upstream_url || '',
        extra_domains_text: Array.isArray(extra) ? extra.join('\n') : '',
        ai_context: site.ai_context || '',
      });
    } catch {
      setFormData({
        domain: site.domain || '',
        upstream_url: site.upstream_url || '',
        extra_domains_text: '',
        ai_context: site.ai_context || '',
      });
    }
    setShowModal(true);
  };

  const toggleSiteEnabled = async (site: Site) => {
    const key = `enabled:${site.id}`;
    if (toggling[key]) return;
    setToggling((m) => ({ ...m, [key]: true }));
    try {
      const nextStatus = (site.status || 'inactive') === 'active' ? 'inactive' : 'active';
      await api.put(`/sites/${site.id}`, { status: nextStatus });
      await loadSites();
    } catch (e: any) {
      toast.error('切换失败：' + (e?.response?.data?.error || '未知错误'));
    } finally {
      setToggling((m) => ({ ...m, [key]: false }));
    }
  };

  const toggleWAF = async (site: Site) => {
    const key = `waf:${site.id}`;
    if (toggling[key]) return;
    setToggling((m) => ({ ...m, [key]: true }));
    try {
      await api.put(`/sites/${site.id}`, { protection_enabled: !site.protection_enabled });
      await loadSites();
    } catch (e: any) {
      toast.error('切换失败：' + (e?.response?.data?.error || '未知错误'));
    } finally {
      setToggling((m) => ({ ...m, [key]: false }));
    }
  };

  const toggleSSL = async (site: Site) => {
    // Turn off SSL immediately
    if (site.ssl_enabled) {
      const key = `ssl:${site.id}`;
      if (toggling[key]) return;
      setToggling((m) => ({ ...m, [key]: true }));
      try {
        await api.post(`/sites/${site.id}/ssl`, { enable: false });
        await loadSites();
      } catch (e: any) {
        toast.error('切换失败：' + (e?.response?.data?.error || '未知错误'));
      } finally {
        setToggling((m) => ({ ...m, [key]: false }));
      }
      return;
    }

    // Enable SSL: must choose an existing certificate
    setShowEnableCertModal(true);
    setEnableCertSite(site);
    setEnableSelectedCertId(site.ssl_cert_id || '');
    setLoadingEnableCerts(true);
    try {
      const res = await api.get<any, SiteCertificate[]>(`/sites/${site.id}/certificates`);
      const list = Array.isArray(res) ? res : [];
      setEnableCerts(list);
      if (list.length === 0) {
        toast.warning('该站点暂无SSL证书，请先到侧边栏「SSL证书管理」申请或导入证书');
      }
    } catch {
      setEnableCerts([]);
    } finally {
      setLoadingEnableCerts(false);
    }
  };

  const enableWithSelectedCert = async () => {
    if (!enableCertSite) return;
    if (enableSelectedCertId === '') {
      toast.warning('请选择证书');
      return;
    }
    const key = `ssl:${enableCertSite.id}`;
    setToggling((m) => ({ ...m, [key]: true }));
    try {
      await api.post(`/sites/${enableCertSite.id}/ssl`, { enable: true, cert_id: Number(enableSelectedCertId) });
      await loadSites();
      setShowEnableCertModal(false);
      setEnableCertSite(null);
    } catch (e: any) {
      toast.error('开启SSL失败：' + (e?.response?.data?.error || '未知错误'));
    } finally {
      setToggling((m) => ({ ...m, [key]: false }));
    }
  };

  const Switch = ({
    checked,
    disabled,
    onClick,
    label,
  }: {
    checked: boolean;
    disabled?: boolean;
    onClick: () => void;
    label: string;
  }) => (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      aria-pressed={checked}
      title={label}
      className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors ${
        checked ? 'bg-gray-900' : 'bg-gray-200'
      } ${disabled ? 'opacity-60 cursor-not-allowed' : ''}`}
    >
      <span
        className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform ${
          checked ? 'translate-x-5' : 'translate-x-1'
        }`}
      />
    </button>
  );

  const handleDelete = async (id: number) => {
    const ok = await dialog.confirm({
      title: '确认删除',
      message: '确定要删除此站点吗？',
      danger: true,
      confirmText: '删除',
    });
    if (!ok) return;
    try {
      await api.delete(`/sites/${id}`);
      loadSites();
    } catch (error) {
      console.error('删除站点失败:', error);
    }
  };

  return (
    <div className="space-y-6 animate-fade-in">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-gray-900">站点管理</h1>
          <p className="text-gray-500 mt-1 text-sm">配置需要保护的Web站点及防护策略</p>
        </div>
        <div className="flex items-center gap-2">
          <Button 
            onClick={handleRefresh} 
            variant="outline" 
            className="flex items-center gap-2"
            disabled={refreshing}
          >
            <RefreshCw className={`w-4 h-4 ${refreshing ? 'animate-spin' : ''}`} />
            刷新
          </Button>
          <Button onClick={openAddModal} className="flex items-center gap-2">
            <Plus className="w-4 h-4" />
            添加站点
          </Button>
        </div>
      </div>

      {/* 表格 */}
      <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-gray-50 border-b border-gray-200">
              <tr>
                <th className="px-4 py-3 text-left font-medium text-gray-600">域名</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">DNS</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">上游服务器</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">站点</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">WAF</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">SSL</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">证书到期</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {sites.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center text-gray-500">
                    暂无站点，点击右上角添加
                  </td>
                </tr>
              ) : (
                sites.map((site) => (
                  <tr key={site.id} className="hover:bg-gray-50 transition-colors">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <Globe className="w-4 h-4 text-gray-400" />
                        <span className="font-medium text-gray-900">{site.domain}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      {site.dns_status === 'ok' ? (
                        <div className="flex items-center gap-2">
                          <span className="inline-flex items-center px-2 py-1 rounded-full text-xs font-medium bg-green-100 text-green-700">
                            正常
                          </span>
                        </div>
                      ) : (
                        <div className="flex items-center gap-2">
                          <span className="inline-flex items-center px-2 py-1 rounded-full text-xs font-medium bg-red-100 text-red-700">
                            <AlertCircle className="w-3 h-3 mr-1" />A记录异常
                          </span>
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <code className="text-xs bg-gray-100 px-2 py-1 rounded text-gray-600 font-mono">{site.upstream_url}</code>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <Switch
                        checked={(site.status || 'inactive') === 'active'}
                        disabled={!!toggling[`enabled:${site.id}`] || site.dns_status !== 'ok'}
                        onClick={() => toggleSiteEnabled(site)}
                        label={
                          site.dns_status !== 'ok' 
                            ? 'DNS A记录异常，无法开启站点' 
                            : (site.status || 'inactive') === 'active' ? '点击关闭站点' : '点击开启站点'
                        }
                      />
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <Switch
                        checked={!!site.protection_enabled}
                        disabled={!!toggling[`waf:${site.id}`] || site.dns_status !== 'ok'}
                        onClick={() => toggleWAF(site)}
                        label={
                          site.dns_status !== 'ok'
                            ? 'DNS A记录异常，无法开启WAF'
                            : site.protection_enabled ? '点击关闭WAF' : '点击开启WAF'
                        }
                      />
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <div className="flex items-center gap-2">
                        <Switch
                          checked={!!site.ssl_enabled}
                          disabled={!!toggling[`ssl:${site.id}`] || site.dns_status !== 'ok'}
                          onClick={() => toggleSSL(site)}
                          label={
                            site.dns_status !== 'ok'
                              ? 'DNS A记录异常，无法开启SSL'
                              : site.ssl_enabled ? '点击关闭SSL(仅HTTP反代)' : '点击开启SSL(ACME/手工证书)'
                          }
                        />
                      </div>
                      {!site.ssl_enabled && !site.ssl_ready && (
                        <div className="text-[11px] text-gray-500 mt-1">需先申请证书成功</div>
                      )}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      {site.ssl_enabled ? (
                        certInfo[site.id]?.not_after ? (
                          <span className="text-xs text-gray-600">
                            {new Date(certInfo[site.id].not_after!).toLocaleDateString('zh-CN')}
                          </span>
                        ) : certInfo[site.id]?.status === 'not_issued' ? (
                          <span className="text-xs text-gray-400">未签发</span>
                        ) : certInfo[site.id]?.status === 'error' ? (
                          <span className="text-xs text-red-500">加载失败</span>
                        ) : (
                          <span className="text-xs text-gray-400">-</span>
                        )
                      ) : (
                        <span className="text-xs text-gray-400">-</span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-1">
                        <button
                          onClick={() => handleEdit(site)}
                          className="p-1.5 text-gray-400 hover:text-gray-900 hover:bg-gray-100 rounded transition-colors"
                          title="编辑"
                        >
                          <Edit className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => handleDelete(site.id)}
                          className="p-1.5 text-gray-400 hover:text-red-600 hover:bg-red-50 rounded transition-colors"
                          title="删除"
                        >
                          <Trash2 className="w-4 h-4" />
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

      {showModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <Card className="w-full max-w-lg max-h-[90vh] overflow-y-auto">
            <CardHeader>
              <CardTitle>{editingSite ? '编辑站点' : '添加站点'}</CardTitle>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleSubmit} className="space-y-5">
                <div className="space-y-4">
                  <div>
                    <label className="block text-sm font-medium text-gray-700 mb-1">域名</label>
                    <Input
                      type="text"
                      value={formData.domain}
                      onChange={(e) => setFormData({ ...formData, domain: e.target.value })}
                      placeholder="example.com"
                      required
                    />
                  </div>
                  <div>
                    <label className="block text-sm font-medium text-gray-700 mb-1">上游服务器</label>
                    <Input
                      type="text"
                      value={formData.upstream_url}
                      onChange={(e) => setFormData({ ...formData, upstream_url: e.target.value })}
                      placeholder="http://localhost:8080"
                      required
                    />
                  </div>

                  <div>
                    <label className="block text-sm font-medium text-gray-700 mb-1">其他域名（每行一个）</label>
                    <textarea
                      value={formData.extra_domains_text}
                      onChange={(e) => setFormData({ ...formData, extra_domains_text: e.target.value })}
                      className="flex w-full rounded-md border border-gray-300 bg-white px-3 py-2 text-sm text-gray-900 placeholder:text-gray-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-gray-900 focus-visible:border-gray-900 disabled:cursor-not-allowed disabled:opacity-50 min-h-[110px]"
                      placeholder="www.example.com\napi.example.com"
                    />
                  </div>

                  <div>
                    <label className="block text-sm font-medium text-gray-700 mb-1">站点预设词（可选）</label>
                    <textarea
                      value={formData.ai_context}
                      onChange={(e) => setFormData({ ...formData, ai_context: e.target.value })}
                      className="flex w-full rounded-md border border-gray-300 bg-white px-3 py-2 text-sm text-gray-900 placeholder:text-gray-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-gray-900 focus-visible:border-gray-900 disabled:cursor-not-allowed disabled:opacity-50 min-h-[90px]"
                      placeholder="例如：电商平台，主要销售电子产品；内部管理系统，仅限公司员工访问；公共 API 服务等。此信息将帮助 AI 更准确地判断流量是否异常。"
                    />
                    <p className="text-xs text-gray-500 mt-1">为 AI 审计提供站点背景信息，帮助更准确地识别攻击</p>
                  </div>
                </div>

                <div className="flex justify-end gap-3 pt-4 border-t border-gray-100">
                  <Button type="button" variant="outline" onClick={closeSiteModal}>
                    取消
                  </Button>
                  <Button type="submit">
                    保存
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>
        </div>
      )}



      {/* 启用SSL选择证书弹窗 */}
      {showEnableCertModal && enableCertSite && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <Card className="w-full max-w-lg">
            <CardHeader>
              <CardTitle>选择 SSL 证书（{enableCertSite.domain}）</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {loadingEnableCerts ? (
                <Loading size="sm" />
              ) : enableCerts.length === 0 ? (
                <div className="text-sm text-gray-500">暂无可用证书，请先在下方「SSL证书管理」申请或导入</div>
              ) : (
                <select
                  value={enableSelectedCertId}
                  onChange={(e) => setEnableSelectedCertId(e.target.value ? Number(e.target.value) : '')}
                  className="w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-sm focus:outline-none focus:ring-1 focus:ring-ring"
                >
                  <option value="">请选择证书</option>
                  {enableCerts
                    .filter((c) => c.status === 'success')
                    .map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.type.toUpperCase()}{c.type === 'acme' && c.acme_email ? `(${c.acme_email})` : ''} - 到期:{c.not_after ? new Date(c.not_after).toLocaleDateString('zh-CN') : '-'}
                      </option>
                    ))}
                </select>
              )}

              <div className="flex justify-end gap-3">
                <Button type="button" variant="outline" onClick={() => { setShowEnableCertModal(false); setEnableCertSite(null); }}>
                  取消
                </Button>
                <Button onClick={enableWithSelectedCert} disabled={!!toggling[`ssl:${enableCertSite.id}`]}>
                  开启SSL
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
