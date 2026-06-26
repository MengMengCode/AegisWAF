import { useEffect, useState } from 'react';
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
  status: string;
  acme_email?: string;
}

interface SiteCertificate {
  id: number;
  site_id: number;
  domain: string;
  domains?: string;
  type: 'acme' | 'manual' | string;
  acme_email?: string;
  acme_directory_url?: string;
  challenge_type?: string;
  dns_records?: string;
  not_after?: string;
  issuer?: string;
  status: 'pending' | 'running' | 'success' | 'failed' | string;
  message?: string;
  created_at?: string;
}

export default function SSLCertificates() {
  const dialog = useDialog();
  const toast = useToast();
  const [sites, setSites] = useState<Site[]>([]);

  // ACME accounts
  const [acmeAccounts, setAcmeAccounts] = useState<string[]>([]);
  const [newAcmeEmail, setNewAcmeEmail] = useState('');
  const [savingAcmeAccounts, setSavingAcmeAccounts] = useState(false);

  // ZeroSSL EAB
  const [zeroSSLEABKID, setZeroSSLEABKID] = useState('');
  const [zeroSSLEABHMACKeySet, setZeroSSLEABHMACKeySet] = useState(false);
  const [showZeroSSLEABModal, setShowZeroSSLEABModal] = useState(false);
  const [editingZeroSSLEABKID, setEditingZeroSSLEABKID] = useState('');
  const [editingZeroSSLEABHMACKey, setEditingZeroSSLEABHMACKey] = useState('');
  const [savingZeroSSLEAB, setSavingZeroSSLEAB] = useState(false);

  // Certificates
  const [allCerts, setAllCerts] = useState<SiteCertificate[]>([]);
  const [loadingCerts, setLoadingCerts] = useState(false);

  const certsSignature = (items: SiteCertificate[]) => {
    // Only include fields that affect list rendering, to reduce unnecessary refresh flicker.
    const normalized = (items || []).map((c) => ({
      id: c.id,
      site_id: c.site_id,
      domain: c.domain,
      domains: c.domains,
      type: c.type,
      acme_email: c.acme_email,
      challenge_type: c.challenge_type,
      status: c.status,
      message: c.message,
      issuer: c.issuer,
      not_after: c.not_after,
      dns_records: c.dns_records,
      created_at: c.created_at,
    }));
    return JSON.stringify(normalized);
  };

  // Apply ACME
  const [applySiteId, setApplySiteId] = useState<number | ''>('');
  const [applyAcmeEmail, setApplyAcmeEmail] = useState('');
  const [applyChallengeType, setApplyChallengeType] = useState<'http-01' | 'dns-01'>('http-01');
  const [applyCA, setApplyCA] = useState<'letsencrypt' | 'zerossl'>('letsencrypt');
  const [applyingAcme, setApplyingAcme] = useState(false);

  // Manual import
  const [importSiteId, setImportSiteId] = useState<number | ''>('');
  const [manualCertPEM, setManualCertPEM] = useState('');
  const [manualKeyPEM, setManualKeyPEM] = useState('');
  const [importingManual, setImportingManual] = useState(false);
  const [inspectingManual, setInspectingManual] = useState(false);
  const [manualInfo, setManualInfo] = useState<{ cn?: string; dns_names?: string[]; not_after?: string; issuer?: string } | null>(null);
  const [lastInspectedPEM, setLastInspectedPEM] = useState('');

  // Modals
  const [showAcmeAccountsModal, setShowAcmeAccountsModal] = useState(false);
  const [showApplyModal, setShowApplyModal] = useState(false);
  const [showImportModal, setShowImportModal] = useState(false);

  // DNS-01 confirm modal
  const [showDNSModal, setShowDNSModal] = useState(false);
  const [dnsCert, setDnsCert] = useState<SiteCertificate | null>(null);
  const [confirmingDNS, setConfirmingDNS] = useState(false);

  // View certificate detail modal
  const [showViewModal, setShowViewModal] = useState(false);
  const [viewingCert, setViewingCert] = useState<{
    id: number;
    domain: string;
    domains?: string;
    type: string;
    acme_email?: string;
    challenge_type?: string;
    cert_pem?: string;
    key_pem?: string;
    not_after?: string;
    issuer?: string;
    status: string;
    cert_info?: {
      cn?: string;
      dns_names?: string[];
      not_before?: string;
      not_after?: string;
      issuer?: string;
      serial_number?: string;
      signature_algo?: string;
      public_key_algo?: string;
      public_key_bits?: number;
    };
  } | null>(null);
  const [loadingViewCert, setLoadingViewCert] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const parseJSONList = <T,>(raw?: string): T[] => {
    if (!raw) return [];
    try {
      const v = JSON.parse(raw);
      return Array.isArray(v) ? (v as T[]) : [];
    } catch {
      return [];
    }
  };

  const getDNSRecords = (cert?: SiteCertificate | null): Array<{ type?: string; name?: string; value?: string }> => {
    return parseJSONList<{ type?: string; name?: string; value?: string }>(cert?.dns_records);
  };

  const loadSites = async () => {
    try {
      const res = await api.get<any, Site[]>('/sites');
      setSites(Array.isArray(res) ? res : []);
    } catch {
      setSites([]);
    }
  };

  const loadSystemSettings = async () => {
    try {
      const res = await api.get<
        any,
        {
          acme_accounts?: string[];
          zerossl_eab_kid?: string;
          zerossl_eab_hmac_key_set?: boolean;
        }
      >('/system/settings');
      setAcmeAccounts(Array.isArray(res.acme_accounts) ? res.acme_accounts : []);
      setZeroSSLEABKID((res.zerossl_eab_kid || '').trim());
      setZeroSSLEABHMACKeySet(!!res.zerossl_eab_hmac_key_set);
    } catch {
      setAcmeAccounts([]);
      setZeroSSLEABKID('');
      setZeroSSLEABHMACKeySet(false);
    }
  };

  const saveAcmeAccounts = async (next: string[]) => {
    setSavingAcmeAccounts(true);
    try {
      await api.put('/system/settings', { acme_accounts: next });
      await loadSystemSettings();
    } catch (e: any) {
      toast.error('保存 ACME 账号失败：' + (e?.response?.data?.error || '未知错误'));
    } finally {
      setSavingAcmeAccounts(false);
    }
  };

  const openZeroSSLEABModal = () => {
    setEditingZeroSSLEABKID(zeroSSLEABKID || '');
    setEditingZeroSSLEABHMACKey('');
    setShowZeroSSLEABModal(true);
  };

  const saveZeroSSLEAB = async () => {
    const kid = editingZeroSSLEABKID.trim();
    const key = editingZeroSSLEABHMACKey.trim();
    if (!kid) {
      toast.warning('请填写 ZeroSSL EAB KID');
      return;
    }
    if (!key) {
      toast.warning('请填写 ZeroSSL EAB HMAC Key');
      return;
    }
    setSavingZeroSSLEAB(true);
    try {
      await api.put('/system/settings', {
        zerossl_eab_kid: kid,
        zerossl_eab_hmac_key: key,
      });
      await loadSystemSettings();
      setShowZeroSSLEABModal(false);
      setEditingZeroSSLEABHMACKey('');
    } catch (e: any) {
      toast.error('保存 ZeroSSL EAB 失败：' + (e?.response?.data?.error || '未知错误'));
    } finally {
      setSavingZeroSSLEAB(false);
    }
  };

  const addAcmeAccount = async () => {
    const email = newAcmeEmail.trim();
    if (!email) return;
    const next = Array.from(new Set([...(acmeAccounts || []), email]));
    await saveAcmeAccounts(next);
    setNewAcmeEmail('');
  };

  const removeAcmeAccount = async (email: string) => {
    const next = (acmeAccounts || []).filter((x) => x !== email);
    await saveAcmeAccounts(next);
  };

  const loadAllCerts = async () => {
    setLoadingCerts(true);
    try {
      const res = await api.get<any, SiteCertificate[]>(`/certificates`);
      const next = Array.isArray(res) ? res : [];
      setAllCerts((prev) => {
        if (certsSignature(prev) === certsSignature(next)) return prev;
        return next;
      });
    } catch {
      setAllCerts([]);
    } finally {
      setLoadingCerts(false);
    }
  };

  useEffect(() => {
    loadSites();
    loadSystemSettings();
    loadAllCerts();
  }, []);

  useEffect(() => {
    if (!showApplyModal) return;
    if (sites.length > 0 && applySiteId === '') {
      setApplySiteId(sites[0].id);
    }
  }, [showApplyModal, sites]);

  useEffect(() => {
    if (!showImportModal) return;
    if (sites.length > 0 && importSiteId === '') {
      setImportSiteId(sites[0].id);
    }
  }, [showImportModal, sites]);

  useEffect(() => {
    if (!showApplyModal) return;
    if (typeof applySiteId !== 'number') return;
    const site = sites.find((s) => s.id === applySiteId);
    setApplyAcmeEmail(site?.acme_email || acmeAccounts[0] || '');
  }, [showApplyModal, applySiteId, sites, acmeAccounts]);

  useEffect(() => {
    const hasRunning = allCerts.some((c) => c.status === 'pending' || c.status === 'running');
    if (!hasRunning) return;
    const timer = window.setInterval(async () => {
      await loadAllCerts();
    }, 1500);
    return () => window.clearInterval(timer);
  }, [allCerts]);

  useEffect(() => {
    if (!showImportModal) return;
    const pem = manualCertPEM.trim();
    if (!pem || pem.length < 100) {
      setManualInfo(null);
      return;
    }
    if (pem === lastInspectedPEM) return;

    const timer = window.setTimeout(async () => {
      setInspectingManual(true);
      try {
        const info = await api.post<any, { cn?: string; dns_names?: string[]; not_after?: string; issuer?: string }>(
          '/certificates/inspect',
          { cert_pem: pem }
        );
        setManualInfo(info || null);
        setLastInspectedPEM(pem);

        const domainsRaw = Array.from(
          new Set([
            ...(info?.dns_names || []),
            info?.cn || '',
          ])
        )
          .map((s) => (s || '').toLowerCase().trim())
          .filter(Boolean);

        const matches = sites
          .filter((s) => {
            const main = (s.domain || '').toLowerCase().trim();
            let extra: string[] = [];
            try {
              extra = s.extra_domains ? JSON.parse(s.extra_domains) : [];
            } catch {
              extra = [];
            }
            const siteDomains = Array.from(
              new Set([main, ...(Array.isArray(extra) ? extra : [])].map((x) => (x || '').toLowerCase().trim()).filter(Boolean))
            );
            if (siteDomains.length === 0) return false;

            return siteDomains.some((d) =>
              domainsRaw.some((x) => {
                if (x === d) return true;
                if (x.startsWith('*.')) {
                  const suffix = x.slice(2);
                  return suffix && d.endsWith('.' + suffix);
                }
                return false;
              })
            );
          })
          .map((s) => s.id);

        if (matches.length === 1) {
          setImportSiteId(matches[0]);
        }
      } catch {
        // ignore inspect errors
      } finally {
        setInspectingManual(false);
      }
    }, 600);

    return () => window.clearTimeout(timer);
  }, [manualCertPEM, showImportModal, sites, lastInspectedPEM]);

  const applyAcmeCert = async () => {
    if (typeof applySiteId !== 'number') {
      toast.warning('请选择站点');
      return;
    }
    if (!applyAcmeEmail.trim()) {
      toast.warning('请选择 ACME 邮箱');
      return;
    }

    if (applyCA === 'zerossl' && (!zeroSSLEABKID.trim() || !zeroSSLEABHMACKeySet)) {
      toast.warning('ZeroSSL 需要先设置 EAB（KID/HMAC Key）');
      return;
    }

    setApplyingAcme(true);
    try {
      const cert = await api.post<any, SiteCertificate>(`/sites/${applySiteId}/certificates/acme`, {
        acme_email: applyAcmeEmail.trim(),
        challenge_type: applyChallengeType,
        ca: applyCA,
      });
      await loadAllCerts();

      if (applyChallengeType === 'dns-01') {
        setDnsCert(cert || null);
        setShowDNSModal(true);
      }
    } catch (e: any) {
      toast.error('申请失败：' + (e?.response?.data?.error || '未知错误'));
    } finally {
      setApplyingAcme(false);
    }
  };

  const confirmDNS = async () => {
    if (!dnsCert) return;
    setConfirmingDNS(true);
    try {
      await api.post(`/sites/${dnsCert.site_id}/certificates/${dnsCert.id}/acme/dns/confirm`, {});
      await loadAllCerts();
      setShowDNSModal(false);
      setDnsCert(null);
    } catch (e: any) {
      toast.error('检测/签发失败：' + (e?.response?.data?.error || '未知错误'));
    } finally {
      setConfirmingDNS(false);
    }
  };

  const viewCertDetail = async (cert: SiteCertificate) => {
    setShowViewModal(true);
    setLoadingViewCert(true);
    setViewingCert(null);
    try {
      const res = await api.get<any, any>(`/certificates/${cert.id}`);
      setViewingCert(res);
    } catch (e: any) {
      toast.error('获取证书详情失败：' + (e?.response?.data?.error || '未知错误'));
      setShowViewModal(false);
    } finally {
      setLoadingViewCert(false);
    }
  };

  const copyToClipboard = async (text: string, field: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 2000);
    } catch {
      toast.error('复制失败');
    }
  };

  const renewCert = async (cert: SiteCertificate) => {
    const ok = await dialog.confirm({
      title: '确认续期',
      message: '确定要续期该证书吗？将重新申请新证书。',
      danger: true,
      confirmText: '续期',
    });
    if (!ok) return;
    try {
      const next = await api.post<any, SiteCertificate>(`/sites/${cert.site_id}/certificates/${cert.id}/renew`, {
        challenge_type: cert.challenge_type || 'http-01',
      });
      await loadAllCerts();
      if ((next?.challenge_type || '').toLowerCase() === 'dns-01') {
        setDnsCert(next || null);
        setShowDNSModal(true);
      }
    } catch (e: any) {
      toast.error('续期失败：' + (e?.response?.data?.error || '未知错误'));
    }
  };

  const importManualCert = async () => {
    if (typeof importSiteId !== 'number') {
      toast.warning('请选择站点');
      return;
    }
    if (!manualCertPEM.trim() || !manualKeyPEM.trim()) {
      toast.warning('请填写证书和私钥');
      return;
    }
    setImportingManual(true);
    try {
      await api.post(`/sites/${importSiteId}/certificates/manual`, {
        cert_pem: manualCertPEM,
        key_pem: manualKeyPEM,
      });
      setManualCertPEM('');
      setManualKeyPEM('');
      setManualInfo(null);
      setLastInspectedPEM('');
      await loadAllCerts();
    } catch (e: any) {
      toast.error('导入失败：' + (e?.response?.data?.error || '未知错误'));
    } finally {
      setImportingManual(false);
    }
  };

  const deleteCert = async (cert: SiteCertificate) => {
    const ok = await dialog.confirm({
      title: '确认删除',
      message: '确定要删除该证书吗？',
      danger: true,
      confirmText: '删除',
    });
    if (!ok) return;
    try {
      await api.delete(`/sites/${cert.site_id}/certificates/${cert.id}`);
      await loadAllCerts();
    } catch (e: any) {
      toast.error('删除失败：' + (e?.response?.data?.error || '未知错误'));
    }
  };

  const renderStatus = (status: string) => {
    const s = (status || '').toLowerCase();
    const isOk = s === 'success';
    const isRunning = s === 'pending' || s === 'running';
    const cls = isOk ? 'bg-green-100 text-green-700' : isRunning ? 'bg-yellow-100 text-yellow-700' : 'bg-red-100 text-red-700';
    return (
      <span className={`inline-flex items-center px-2 py-1 rounded-full text-xs font-medium ${cls}`}>
        {isOk ? '正常' : isRunning ? '申请中' : '异常'}
      </span>
    );
  };

  const renderMethod = (c: SiteCertificate) => {
    if ((c.type || '').toLowerCase() !== 'acme') return (c.type || '-').toUpperCase();
    const ct = (c.challenge_type || 'http-01').toLowerCase();
    return `ACME/${ct}`;
  };

  const openDNSRecords = (cert: SiteCertificate) => {
    setDnsCert(cert || null);
    setShowDNSModal(true);
  };

  const isApplying = (c: SiteCertificate) => {
    const s = (c.status || '').toLowerCase();
    return s === 'pending' || s === 'running';
  };

  return (
    <div className="space-y-6 animate-fade-in">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-gray-900">SSL证书管理</h1>
        <p className="text-gray-500 mt-1 text-sm">管理证书申请/导入与证书列表</p>
      </div>

      <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
        {/* 顶部功能按钮 */}
        <div className="px-4 py-3 border-b border-gray-200 flex items-center gap-2 flex-wrap">
          <Button onClick={() => setShowApplyModal(true)}>申请证书</Button>
          <Button onClick={() => setShowImportModal(true)}>上传证书</Button>
          <Button variant="outline" onClick={() => setShowAcmeAccountsModal(true)}>Acme 账户</Button>
          <Button variant="outline" onClick={openZeroSSLEABModal}>ZeroSSL EAB 设置</Button>
        </div>

        {/* 标题 */}
        <div className="px-4 py-4">
          <div className="text-xl font-bold text-gray-900">证书</div>
        </div>

        {/* 表格 */}
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-gray-50 border-t border-b border-gray-200">
              <tr>
                <th className="px-4 py-3 text-left font-medium text-gray-600">域名</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">申请方式</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">Acme 账号</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">状态</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">颁发组织</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">到期</th>
                <th className="px-4 py-3 text-left font-medium text-gray-600">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {loadingCerts ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center"><Loading size="sm" /></td>
                </tr>
              ) : allCerts.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-gray-500">暂无证书，请先申请或上传</td>
                </tr>
              ) : (
                allCerts.map((c) => (
                  <tr key={c.id} className="hover:bg-gray-50 transition-colors">
                    <td className="px-4 py-3">
                      <div className="space-y-1">
                        <div className="font-medium text-gray-900 break-all">{c.domain || (sites.find((s) => s.id === c.site_id)?.domain ?? '-')}</div>
                        {(() => {
                          const ds = parseJSONList<string>(c.domains).map((x) => (x || '').toLowerCase().trim()).filter(Boolean);
                          if (ds.length <= 1) return null;
                          return (
                            <div className="text-xs text-gray-500 break-all">SAN：{ds.join('，')}</div>
                          );
                        })()}
                        {c.message ? (
                          <div className="text-xs text-gray-500 break-all">{c.message}</div>
                        ) : null}
                      </div>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">{renderMethod(c)}</td>
                    <td className="px-4 py-3">
                      <span className="text-gray-700 break-all">{c.acme_email || '-'}</span>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <div className="flex items-center gap-2">
                        {renderStatus(c.status)}
                      </div>
                    </td>
                    <td className="px-4 py-3">{c.issuer || '-'}</td>
                    <td className="px-4 py-3 whitespace-nowrap">{c.not_after ? new Date(c.not_after).toLocaleDateString('zh-CN') : '-'}</td>
                    <td className="px-4 py-3 whitespace-nowrap space-x-1">
                      {c.status === 'success' && (
                        <Button variant="outline" size="sm" onClick={() => viewCertDetail(c)}>查看</Button>
                      )}
                      {((c.type || '').toLowerCase() === 'acme') ? (
                        <>
                          {((c.challenge_type || '').toLowerCase() === 'dns-01' && isApplying(c) && getDNSRecords(c).length > 0) ? (
                            <Button variant="outline" size="sm" onClick={() => openDNSRecords(c)}>DNS记录</Button>
                          ) : null}
                          {!isApplying(c) ? (
                            <Button variant="outline" size="sm" onClick={() => renewCert(c)}>续期</Button>
                          ) : null}
                          <Button variant="outline" size="sm" onClick={() => deleteCert(c)}>删除</Button>
                        </>
                      ) : (
                        <Button variant="outline" size="sm" onClick={() => deleteCert(c)}>删除</Button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {showDNSModal && dnsCert && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4" onClick={() => { setShowDNSModal(false); setDnsCert(null); }}>
          <div className="w-full max-w-3xl" onClick={(e) => e.stopPropagation()}>
            <Card>
              <CardHeader>
                <CardTitle>DNS 解析申请（TXT 记录）</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="text-sm text-gray-600">请在域名 DNS 中添加以下 TXT 记录，等待生效后点击“完成设置”。</div>

                <div className="overflow-x-auto border border-gray-200 rounded">
                  <table className="w-full text-sm">
                    <thead className="bg-gray-50 border-b border-gray-200">
                      <tr>
                        <th className="px-4 py-2 text-left font-medium text-gray-600">类型</th>
                        <th className="px-4 py-2 text-left font-medium text-gray-600">记录名</th>
                        <th className="px-4 py-2 text-left font-medium text-gray-600">记录值</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-100">
                      {getDNSRecords(dnsCert).length === 0 ? (
                        <tr>
                          <td colSpan={3} className="px-4 py-6 text-center text-gray-500">暂无 DNS 记录信息，请重新发起申请</td>
                        </tr>
                      ) : (
                        getDNSRecords(dnsCert).map((r, idx) => (
                          <tr key={idx}>
                            <td className="px-4 py-2 whitespace-nowrap">{r.type || 'TXT'}</td>
                            <td className="px-4 py-2 break-all">{r.name || '-'}</td>
                            <td className="px-4 py-2 break-all">{r.value || '-'}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>

                <div className="flex justify-end gap-2">
                  <Button variant="outline" onClick={() => { setShowDNSModal(false); setDnsCert(null); }}>关闭</Button>
                  <Button disabled={confirmingDNS || getDNSRecords(dnsCert).length === 0} onClick={confirmDNS}>
                    {confirmingDNS ? '检测中…' : '完成设置'}
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {showAcmeAccountsModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4" onClick={() => setShowAcmeAccountsModal(false)}>
          <div className="w-full max-w-2xl" onClick={(e) => e.stopPropagation()}>
            <Card>
              <CardHeader>
                <CardTitle>ACME 邮箱管理</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="text-sm text-gray-500">用于申请免费 SSL 证书的 ACME 账号（邮箱）列表：</div>
                {acmeAccounts.length === 0 ? (
                  <div className="text-sm text-gray-400">暂无账号</div>
                ) : (
                  <div className="space-y-2">
                    {acmeAccounts.map((email) => (
                      <div key={email} className="flex items-center justify-between border border-gray-200 rounded px-3 py-2">
                        <div className="text-sm text-gray-800 break-all">{email}</div>
                        <Button variant="outline" disabled={savingAcmeAccounts} onClick={() => removeAcmeAccount(email)}>
                          删除
                        </Button>
                      </div>
                    ))}
                  </div>
                )}

                <div className="flex items-center gap-2">
                  <Input
                    type="email"
                    value={newAcmeEmail}
                    onChange={(e) => setNewAcmeEmail(e.target.value)}
                    placeholder="name@example.com"
                  />
                  <Button disabled={savingAcmeAccounts} onClick={addAcmeAccount}>添加</Button>
                </div>

                <div className="flex justify-end gap-2">
                  <Button variant="outline" onClick={() => setShowAcmeAccountsModal(false)}>关闭</Button>
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {showZeroSSLEABModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4" onClick={() => setShowZeroSSLEABModal(false)}>
          <div className="w-full max-w-2xl" onClick={(e) => e.stopPropagation()}>
            <Card>
              <CardHeader>
                <CardTitle>ZeroSSL EAB 设置</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="text-sm text-gray-500">
                  申请 ZeroSSL 证书需要配置 EAB（External Account Binding）。
                  当前状态：{zeroSSLEABKID.trim() && zeroSSLEABHMACKeySet ? '已配置' : '未配置'}
                </div>

                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">EAB KID</label>
                  <Input value={editingZeroSSLEABKID} onChange={(e) => setEditingZeroSSLEABKID(e.target.value)} placeholder="从 ZeroSSL 控制台复制" />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">EAB HMAC Key</label>
                  <Input type="password" value={editingZeroSSLEABHMACKey} onChange={(e) => setEditingZeroSSLEABHMACKey(e.target.value)} placeholder="建议填写 base64 字符串" />
                  <div className="text-xs text-gray-500 mt-1">出于安全考虑不回显历史 Key；如需更新请重新粘贴保存。</div>
                </div>

                <div className="flex justify-end gap-2">
                  <Button variant="outline" onClick={() => setShowZeroSSLEABModal(false)}>取消</Button>
                  <Button disabled={savingZeroSSLEAB} onClick={saveZeroSSLEAB}>{savingZeroSSLEAB ? '保存中…' : '保存'}</Button>
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {showApplyModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4" onClick={() => setShowApplyModal(false)}>
          <div className="w-full max-w-2xl" onClick={(e) => e.stopPropagation()}>
            <Card>
              <CardHeader>
                <CardTitle>申请 ACME 证书</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">站点</label>
                  <select
                    value={applySiteId}
                    onChange={(e) => setApplySiteId(e.target.value ? Number(e.target.value) : '')}
                    className="w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-sm focus:outline-none focus:ring-1 focus:ring-ring"
                  >
                    {sites.map((s) => (
                      <option key={s.id} value={s.id}>{s.domain}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">ACME 邮箱</label>
                  <select
                    value={applyAcmeEmail}
                    onChange={(e) => setApplyAcmeEmail(e.target.value)}
                    className="w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-sm focus:outline-none focus:ring-1 focus:ring-ring"
                  >
                    {acmeAccounts.map((email) => (
                      <option key={email} value={email}>{email}</option>
                    ))}
                  </select>
                  {acmeAccounts.length === 0 && (
                    <div className="text-xs text-red-500 mt-1">请先在“管理ACME邮箱”中添加邮箱</div>
                  )}
                </div>

                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">申请方式</label>
                  <select
                    value={applyChallengeType}
                    onChange={(e) => setApplyChallengeType((e.target.value as any) || 'http-01')}
                    className="w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-sm focus:outline-none focus:ring-1 focus:ring-ring"
                  >
                    <option value="http-01">HTTP-01（默认，使用 80 端口）</option>
                    <option value="dns-01">DNS-01（需要配置 TXT 记录）</option>
                  </select>
                </div>

                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">证书渠道</label>
                  <select
                    value={applyCA}
                    onChange={(e) => setApplyCA((e.target.value as any) || 'letsencrypt')}
                    className="w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-sm focus:outline-none focus:ring-1 focus:ring-ring"
                  >
                    <option value="letsencrypt">Let's Encrypt（生产）</option>
                    <option value="zerossl">ZeroSSL（需要配置 EAB）</option>
                  </select>
                  {applyCA === 'zerossl' ? (
                    <div className="text-xs text-gray-500 mt-1">
                      {zeroSSLEABKID.trim() && zeroSSLEABHMACKeySet ? '已配置 EAB，可申请。' : '未配置 EAB，无法申请。请先点击上方“ZeroSSL EAB 设置”。'}
                    </div>
                  ) : null}
                </div>

                <div className="flex justify-end gap-2">
                  <Button variant="outline" onClick={() => setShowApplyModal(false)}>取消</Button>
                  <Button
                    disabled={applyingAcme || acmeAccounts.length === 0 || typeof applySiteId !== 'number' || (applyCA === 'zerossl' && (!zeroSSLEABKID.trim() || !zeroSSLEABHMACKeySet))}
                    onClick={async () => {
                      await applyAcmeCert();
                      setShowApplyModal(false);
                    }}
                  >
                    申请
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {showImportModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4" onClick={() => setShowImportModal(false)}>
          <div className="w-full max-w-3xl" onClick={(e) => e.stopPropagation()}>
            <Card>
              <CardHeader>
                <CardTitle>导入手工证书</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">站点</label>
                  <select
                    value={importSiteId}
                    onChange={(e) => setImportSiteId(e.target.value ? Number(e.target.value) : '')}
                    className="w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-sm focus:outline-none focus:ring-1 focus:ring-ring"
                  >
                    {sites.map((s) => (
                      <option key={s.id} value={s.id}>{s.domain}</option>
                    ))}
                  </select>
                  <div className="text-xs text-gray-500 mt-1">
                    {inspectingManual ? '正在识别证书域名与站点…' : manualInfo?.dns_names?.length || manualInfo?.cn ? (
                      <>识别到域名：{[...(manualInfo.dns_names || []), manualInfo.cn || ''].filter(Boolean).join('，') || '-'}</>
                    ) : '粘贴证书后会自动识别并尝试匹配站点'}
                  </div>
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">证书 PEM</label>
                  <textarea
                    value={manualCertPEM}
                    onChange={(e) => setManualCertPEM(e.target.value)}
                    className="flex w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring min-h-[140px]"
                    placeholder="-----BEGIN CERTIFICATE-----\n..."
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 mb-1">私钥 PEM</label>
                  <textarea
                    value={manualKeyPEM}
                    onChange={(e) => setManualKeyPEM(e.target.value)}
                    className="flex w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring min-h-[140px]"
                    placeholder="-----BEGIN PRIVATE KEY-----\n..."
                  />
                </div>

                <div className="flex justify-end gap-2">
                  <Button variant="outline" onClick={() => setShowImportModal(false)}>取消</Button>
                  <Button
                    disabled={importingManual || typeof importSiteId !== 'number'}
                    onClick={async () => {
                      await importManualCert();
                      setShowImportModal(false);
                    }}
                  >
                    导入
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {showViewModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4" onClick={() => { setShowViewModal(false); setViewingCert(null); }}>
          <div className="w-full max-w-4xl max-h-[90vh] overflow-auto" onClick={(e) => e.stopPropagation()}>
            <Card>
              <CardHeader>
                <CardTitle>证书详情</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {loadingViewCert ? (
                  <div className="flex justify-center py-8"><Loading size="sm" /></div>
                ) : viewingCert ? (
                  <>
                    {/* 基本信息 */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <label className="block text-sm font-medium text-gray-700 mb-1">域名</label>
                        <div className="text-sm text-gray-900 bg-gray-50 rounded px-3 py-2 break-all">
                          {viewingCert.domain || '-'}
                        </div>
                      </div>
                      <div>
                        <label className="block text-sm font-medium text-gray-700 mb-1">状态</label>
                        <div className="text-sm text-gray-900 bg-gray-50 rounded px-3 py-2">
                          {viewingCert.status === 'success' ? (
                            <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-green-100 text-green-800">已签发</span>
                          ) : viewingCert.status}
                        </div>
                      </div>
                      <div>
                        <label className="block text-sm font-medium text-gray-700 mb-1">颁发机构</label>
                        <div className="text-sm text-gray-900 bg-gray-50 rounded px-3 py-2">
                          {viewingCert.cert_info?.issuer || viewingCert.issuer || '-'}
                        </div>
                      </div>
                      <div>
                        <label className="block text-sm font-medium text-gray-700 mb-1">申请方式</label>
                        <div className="text-sm text-gray-900 bg-gray-50 rounded px-3 py-2">
                          {viewingCert.type === 'acme' ? 'ACME 自动申请' : viewingCert.type === 'manual' ? '手动导入' : viewingCert.type}
                        </div>
                      </div>
                    </div>

                    {/* 证书信息 */}
                    {viewingCert.cert_info && (
                      <div className="border border-gray-200 rounded p-4 space-y-3">
                        <div className="text-sm font-medium text-gray-800 mb-2">证书信息</div>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm">
                          <div>
                            <span className="text-gray-500">通用名称 (CN)：</span>
                            <span className="text-gray-900">{viewingCert.cert_info.cn || '-'}</span>
                          </div>
                          <div>
                            <span className="text-gray-500">序列号：</span>
                            <span className="text-gray-900 break-all">{viewingCert.cert_info.serial_number || '-'}</span>
                          </div>
                          <div>
                            <span className="text-gray-500">签名算法：</span>
                            <span className="text-gray-900">{viewingCert.cert_info.signature_algo || '-'}</span>
                          </div>
                          <div>
                            <span className="text-gray-500">公钥算法：</span>
                            <span className="text-gray-900">{viewingCert.cert_info.public_key_algo || '-'} {viewingCert.cert_info.public_key_bits ? `(${viewingCert.cert_info.public_key_bits} bits)` : ''}</span>
                          </div>
                          <div>
                            <span className="text-gray-500">生效时间：</span>
                            <span className="text-gray-900">{viewingCert.cert_info.not_before ? new Date(viewingCert.cert_info.not_before).toLocaleString('zh-CN') : '-'}</span>
                          </div>
                          <div>
                            <span className="text-gray-500">到期时间：</span>
                            <span className="text-gray-900">{viewingCert.cert_info.not_after ? new Date(viewingCert.cert_info.not_after).toLocaleString('zh-CN') : '-'}</span>
                          </div>
                        </div>
                        {viewingCert.cert_info.dns_names && viewingCert.cert_info.dns_names.length > 0 && (
                          <div>
                            <span className="text-gray-500 text-sm">SAN 域名：</span>
                            <div className="text-gray-900 text-sm break-all mt-1">{viewingCert.cert_info.dns_names.join('，')}</div>
                          </div>
                        )}
                      </div>
                    )}

                    {/* 公钥（证书） */}
                    <div>
                      <div className="flex items-center justify-between mb-1">
                        <label className="block text-sm font-medium text-gray-700">证书 (公钥)</label>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => viewingCert.cert_pem && copyToClipboard(viewingCert.cert_pem, 'cert')}
                          disabled={!viewingCert.cert_pem}
                        >
                          {copiedField === 'cert' ? '已复制' : '复制'}
                        </Button>
                      </div>
                      <textarea
                        readOnly
                        value={viewingCert.cert_pem || ''}
                        className="flex w-full rounded-md border border-input bg-gray-50 px-3 py-2 text-sm font-mono shadow-sm focus-visible:outline-none min-h-[160px]"
                        placeholder="无证书内容"
                      />
                    </div>

                    {/* 私钥 */}
                    <div>
                      <div className="flex items-center justify-between mb-1">
                        <label className="block text-sm font-medium text-gray-700">私钥</label>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => viewingCert.key_pem && copyToClipboard(viewingCert.key_pem, 'key')}
                          disabled={!viewingCert.key_pem}
                        >
                          {copiedField === 'key' ? '已复制' : '复制'}
                        </Button>
                      </div>
                      <textarea
                        readOnly
                        value={viewingCert.key_pem || ''}
                        className="flex w-full rounded-md border border-input bg-gray-50 px-3 py-2 text-sm font-mono shadow-sm focus-visible:outline-none min-h-[160px]"
                        placeholder="无私钥内容"
                      />
                    </div>

                    <div className="flex justify-end gap-2">
                      <Button variant="outline" onClick={() => { setShowViewModal(false); setViewingCert(null); }}>关闭</Button>
                    </div>
                  </>
                ) : (
                  <div className="text-center text-gray-500 py-8">无法加载证书详情</div>
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
