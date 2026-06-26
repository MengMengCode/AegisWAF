import { useState, useEffect, FormEvent } from 'react';
import { User, Lock, Shield, Globe, Trash2, Clock, Database, Info, AlertTriangle, Key, FileText, Server } from 'lucide-react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import Loading from '../components/Loading';
import { useDialog } from '../components/ui/dialogProvider';
import { useToast } from '../components/ui/toast';

interface AdminInfo {
  username: string;
  two_fa_enabled: boolean;
  last_login_ip: string;
  last_login_time: string | null;
}

interface SystemSettings {
  admin_path: string;
  public_api_enabled: boolean;
  admin_api_entry_hint: string;
  secure_entry_enabled: boolean;
  secure_entry_path: string;

  geoip_auto_update_enabled: boolean;
  geoip_update_interval_days: number;
  geoip_update_interval_hours: number;
  geoip_update_interval_minutes: number;
  geoip_update_interval_seconds: number;
  geoip_update_url: string;
  geoip_effective_db_path: string;
  geoip_last_update: string;
  geoip_last_error: string;

  traffic_log_retention_days: number;
  attack_log_retention_days: number;
  ai_review_log_retention_days: number;
  ai_profile_log_retention_days: number;
  acme_accounts: string[];
}

interface WhitelistEntry {
  id: number;
  ip: string;
  cidr: string;
  comment: string;
  created_at: string;
}

interface WhitelistForm {
  ip: string;
  cidr: string;
  comment: string;
}

type SettingsTab = 'security-info' | 'system-security' | 'geoip' | 'ip-whitelist' | 'log-settings' | 'clear-logs' | 'about';

const SYSTEM_VERSION = '1.0.0';
const BUILD_NUMBER = '20260108';

export default function Settings() {
  const dialog = useDialog();
  const toast = useToast();
  const [activeTab, setActiveTab] = useState<SettingsTab>('security-info');
  const [adminInfo, setAdminInfo] = useState<AdminInfo | null>(null);
  const [systemSettings, setSystemSettings] = useState<SystemSettings | null>(null);
  const [globalWhitelist, setGlobalWhitelist] = useState<WhitelistEntry[]>([]);
  const [whitelistForm, setWhitelistForm] = useState<WhitelistForm>({ ip: '', cidr: '', comment: '' });
  const [showPasswordModal, setShowPasswordModal] = useState(false);
  const [geoipForm, setGeoipForm] = useState({
    enabled: false,
    interval_days: 0,
    interval_hours: 24,
    interval_minutes: 0,
    interval_seconds: 0,
    url: '',
  });

  // Log retention
  const [trafficLogRetentionDays, setTrafficLogRetentionDays] = useState(0);
  const [attackLogRetentionDays, setAttackLogRetentionDays] = useState(0);
  const [aiReviewLogRetentionDays, setAiReviewLogRetentionDays] = useState(0);
  const [aiProfileLogRetentionDays, setAiProfileLogRetentionDays] = useState(0);

  // Clear logs
  const [clearLogsPassword, setClearLogsPassword] = useState('');
  const [clearLogs2FA, setClearLogs2FA] = useState('');
  const [clearLogsOptions, setClearLogsOptions] = useState({
    traffic: false,
    attack: false,
    ai_review: false,
    ai_profile: false,
  });
  const [clearingLogs, setClearingLogs] = useState(false);

  // Secure entry
  const [secureEntryEnabled, setSecureEntryEnabled] = useState(false);
  const [secureEntryPath, setSecureEntryPath] = useState('');

  // Username change
  const [showUsernameModal, setShowUsernameModal] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [usernamePassword, setUsernamePassword] = useState('');

  const renderSwitch = (checked: boolean, onClick?: () => void) => (
    <button
      type="button"
      onClick={onClick}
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

  const [show2FAModal, setShow2FAModal] = useState(false);
  const [qrUrl, setQrUrl] = useState('');
  const [passwordData, setPasswordData] = useState({
    old_password: '',
    new_password: '',
    confirm_password: '',
  });

  useEffect(() => {
    loadAdminInfo();
    loadSystemSettings();
    loadGlobalWhitelist();
  }, []);

  useEffect(() => {
    if (!systemSettings) return;
    setGeoipForm({
      enabled: !!systemSettings.geoip_auto_update_enabled,
      interval_days: systemSettings.geoip_update_interval_days || 0,
      interval_hours: systemSettings.geoip_update_interval_hours || 24,
      interval_minutes: systemSettings.geoip_update_interval_minutes || 0,
      interval_seconds: systemSettings.geoip_update_interval_seconds || 0,
      url: systemSettings.geoip_update_url || '',
    });
    setTrafficLogRetentionDays(systemSettings.traffic_log_retention_days ?? 0);
    setAttackLogRetentionDays(systemSettings.attack_log_retention_days ?? 0);
    setAiReviewLogRetentionDays(systemSettings.ai_review_log_retention_days ?? 0);
    setAiProfileLogRetentionDays(systemSettings.ai_profile_log_retention_days ?? 0);
    setSecureEntryEnabled(!!systemSettings.secure_entry_enabled);
    setSecureEntryPath(systemSettings.secure_entry_path || '');
  }, [systemSettings]);

  const loadAdminInfo = async () => {
    try {
      const response = await api.get<any, AdminInfo>('/system/admin');
      setAdminInfo(response);
    } catch (error) {
      console.error('加载管理员信息失败:', error);
    }
  };

  const loadSystemSettings = async () => {
    try {
      const response = await api.get<any, SystemSettings>('/system/settings');
      setSystemSettings(response);
    } catch (error) {
      console.error('加载系统设置失败:', error);
    }
  };

  const loadGlobalWhitelist = async () => {
    try {
      const response = await api.get<any, WhitelistEntry[]>('/system/whitelist');
      setGlobalWhitelist(Array.isArray(response) ? response : []);
    } catch (error) {
      console.error('加载全局白名单失败:', error);
    }
  };

  const saveGeoIPSettings = async () => {
    try {
      const totalHours = geoipForm.interval_days * 24 + geoipForm.interval_hours + 
                        geoipForm.interval_minutes / 60 + geoipForm.interval_seconds / 3600;
      const res = await api.put<any, SystemSettings>('/system/settings', {
        geoip_auto_update_enabled: geoipForm.enabled,
        geoip_update_interval_hours: Math.max(1, Math.round(totalHours)),
        geoip_update_interval_days: geoipForm.interval_days,
        geoip_update_interval_minutes: geoipForm.interval_minutes,
        geoip_update_interval_seconds: geoipForm.interval_seconds,
        geoip_update_url: geoipForm.url,
      });
      setSystemSettings(res);
      toast.success('GeoIP 设置已更新');
    } catch (error: any) {
      console.error('更新GeoIP设置失败:', error);
      toast.error('更新失败：' + (error.response?.data?.error || '未知错误'));
    }
  };

  const saveLogRetention = async () => {
    try {
      const res = await api.put<any, SystemSettings>('/system/settings', {
        traffic_log_retention_days: trafficLogRetentionDays,
        attack_log_retention_days: attackLogRetentionDays,
        ai_review_log_retention_days: aiReviewLogRetentionDays,
        ai_profile_log_retention_days: aiProfileLogRetentionDays,
      });
      setSystemSettings(res);
      toast.success('日志保留设置已更新');
    } catch (error: any) {
      console.error('更新日志保留设置失败:', error);
      toast.error('更新失败：' + (error.response?.data?.error || '未知错误'));
    }
  };

  const saveSecureEntry = async () => {
    if (secureEntryEnabled && !secureEntryPath.trim()) {
      toast.warning('请输入安全入口路径');
      return;
    }
    try {
      const res = await api.put<any, SystemSettings>('/system/settings', {
        secure_entry_enabled: secureEntryEnabled,
        secure_entry_path: secureEntryPath.trim(),
      });
      setSystemSettings(res);
      toast.success('系统安全设置已更新');
    } catch (error: any) {
      console.error('更新系统安全设置失败:', error);
      toast.error('更新失败：' + (error.response?.data?.error || '未知错误'));
    }
  };

  const addGlobalWhitelist = async (e: FormEvent) => {
    e.preventDefault();
    if (!whitelistForm.ip.trim() && !whitelistForm.cidr.trim()) {
      toast.warning('请输入IP或CIDR');
      return;
    }
    try {
      await api.post('/system/whitelist', {
        ip: whitelistForm.ip.trim(),
        cidr: whitelistForm.cidr.trim(),
        comment: whitelistForm.comment.trim(),
      });
      setWhitelistForm({ ip: '', cidr: '', comment: '' });
      loadGlobalWhitelist();
    } catch (error: any) {
      console.error('添加白名单失败:', error);
      toast.error('添加失败：' + (error.response?.data?.error || '未知错误'));
    }
  };

  const deleteGlobalWhitelist = async (id: number) => {
    const ok = await dialog.confirm({
      title: '确认删除',
      message: '确定要删除该白名单条目吗？',
      danger: true,
      confirmText: '删除',
    });
    if (!ok) return;
    try {
      await api.delete(`/system/whitelist/${id}`);
      loadGlobalWhitelist();
    } catch (error: any) {
      console.error('删除白名单失败:', error);
      toast.error('删除失败：' + (error.response?.data?.error || '未知错误'));
    }
  };

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    if (passwordData.new_password !== passwordData.confirm_password) {
      toast.warning('两次输入的密码不一致');
      return;
    }
    try {
      await api.put('/system/admin/password', {
        old_password: passwordData.old_password,
        new_password: passwordData.new_password,
      });
      toast.success('密码修改成功');
      setShowPasswordModal(false);
      setPasswordData({ old_password: '', new_password: '', confirm_password: '' });
    } catch (error: any) {
      console.error('修改密码失败:', error);
      toast.error('修改失败：' + (error.response?.data?.error || '未知错误'));
    }
  };

  const handleChangeUsername = async (e: FormEvent) => {
    e.preventDefault();
    if (!newUsername.trim()) {
      toast.warning('请输入新用户名');
      return;
    }
    try {
      await api.put('/system/admin/username', {
        new_username: newUsername.trim(),
        password: usernamePassword,
      });
      toast.success('用户名修改成功');
      setShowUsernameModal(false);
      setNewUsername('');
      setUsernamePassword('');
      loadAdminInfo();
    } catch (error: any) {
      console.error('修改用户名失败:', error);
      toast.error('修改失败：' + (error.response?.data?.error || '未知错误'));
    }
  };

  const handleEnable2FA = async () => {
    try {
      const response = await api.post<any, { qr_url: string }>('/system/admin/2fa/enable');
      setQrUrl(response.qr_url);
      setShow2FAModal(true);
      loadAdminInfo();
    } catch (error: any) {
      console.error('启用2FA失败:', error);
      toast.error('启用失败：' + (error.response?.data?.error || '未知错误'));
    }
  };

  const handleDisable2FA = async () => {
    const ok = await dialog.confirm({
      title: '确认禁用',
      message: '确定要禁用两步验证吗？',
      danger: true,
      confirmText: '禁用',
    });
    if (!ok) return;
    try {
      await api.post('/system/admin/2fa/disable');
      toast.success('2FA已禁用');
      loadAdminInfo();
    } catch (error: any) {
      console.error('禁用2FA失败:', error);
      toast.error('禁用失败：' + (error.response?.data?.error || '未知错误'));
    }
  };

  const handleClearLogs = async (e: FormEvent) => {
    e.preventDefault();
    const selected = Object.entries(clearLogsOptions).filter(([, v]) => v).map(([k]) => k);
    if (selected.length === 0) {
      toast.warning('请至少选择一种日志类型');
      return;
    }
    if (!clearLogsPassword) {
      toast.warning('请输入管理员密码');
      return;
    }
    if (adminInfo?.two_fa_enabled && !clearLogs2FA) {
      toast.warning('请输入2FA验证码');
      return;
    }
    
    const ok = await dialog.confirm({
      title: '确认清除日志',
      message: `确定要清除选中的日志吗？将删除 D+2 之前的数据（即保留最近2天的日志）。此操作不可恢复！`,
      danger: true,
      confirmText: '确认清除',
    });
    if (!ok) return;

    setClearingLogs(true);
    try {
      await api.post('/system/logs/clear', {
        password: clearLogsPassword,
        totp_code: adminInfo?.two_fa_enabled ? clearLogs2FA : undefined,
        log_types: selected,
      });
      toast.success('日志清除成功');
      setClearLogsPassword('');
      setClearLogs2FA('');
      setClearLogsOptions({ traffic: false, attack: false, ai_review: false, ai_profile: false });
    } catch (error: any) {
      console.error('清除日志失败:', error);
      toast.error('清除失败：' + (error.response?.data?.error || '未知错误'));
    } finally {
      setClearingLogs(false);
    }
  };

  const tabs: { key: SettingsTab; label: string; icon: React.ElementType }[] = [
    { key: 'security-info', label: '安全信息修改', icon: User },
    { key: 'system-security', label: '系统安全', icon: Shield },
    { key: 'geoip', label: 'IP信息库管理', icon: Globe },
    { key: 'ip-whitelist', label: '白名单IP限制', icon: Key },
    { key: 'log-settings', label: '日志设置', icon: FileText },
    { key: 'clear-logs', label: '清除日志', icon: Trash2 },
    { key: 'about', label: '系统版本信息', icon: Info },
  ];

  if (!adminInfo) {
    return <Loading />;
  }

  const renderContent = () => {
    switch (activeTab) {
      case 'security-info':
        return (
          <div className="space-y-6 animate-fade-in">
            <div>
              <h3 className="text-lg font-semibold text-gray-900 mb-1">安全信息修改</h3>
              <p className="text-sm text-gray-500">管理全局唯一管理员的账号密码及两步验证设置</p>
            </div>

            {/* 管理员信息 */}
            <div className="bg-gray-50 rounded-lg p-4 border border-gray-200">
              <div className="flex items-center gap-2 mb-4">
                <User className="w-5 h-5 text-blue-600" />
                <h4 className="font-medium text-gray-900">管理员信息</h4>
              </div>
              <div className="space-y-3">
                <div className="flex items-center justify-between py-2 border-b border-gray-200">
                  <span className="text-gray-600">用户名</span>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-gray-900">{adminInfo.username}</span>
                    <button
                      onClick={() => setShowUsernameModal(true)}
                      className="text-xs text-blue-600 hover:text-blue-700"
                    >
                      修改
                    </button>
                  </div>
                </div>
                <div className="flex items-center justify-between py-2 border-b border-gray-200">
                  <span className="text-gray-600">最后登录IP</span>
                  <span className="font-mono text-gray-900">{adminInfo.last_login_ip || '未知'}</span>
                </div>
                <div className="flex items-center justify-between py-2">
                  <span className="text-gray-600">最后登录时间</span>
                  <span className="text-gray-900">
                    {adminInfo.last_login_time
                      ? new Date(adminInfo.last_login_time).toLocaleString('zh-CN')
                      : '从未登录'}
                  </span>
                </div>
              </div>
            </div>

            {/* 密码管理 */}
            <div className="bg-gray-50 rounded-lg p-4 border border-gray-200">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-2">
                  <Lock className="w-5 h-5 text-green-600" />
                  <h4 className="font-medium text-gray-900">密码管理</h4>
                </div>
                <Button size="sm" onClick={() => setShowPasswordModal(true)}>
                  修改密码
                </Button>
              </div>
              <p className="text-sm text-gray-500">定期修改密码可以提高账户安全性</p>
            </div>

            {/* 两步验证 */}
            <div className="bg-gray-50 rounded-lg p-4 border border-gray-200">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-2">
                  <Shield className="w-5 h-5 text-purple-600" />
                  <h4 className="font-medium text-gray-900">两步验证 (2FA)</h4>
                </div>
                {adminInfo.two_fa_enabled ? (
                  <Button size="sm" variant="outline" className="text-red-600 border-red-200 hover:bg-red-50" onClick={handleDisable2FA}>
                    禁用2FA
                  </Button>
                ) : (
                  <Button size="sm" onClick={handleEnable2FA}>
                    启用2FA
                  </Button>
                )}
              </div>
              <p className="text-sm text-gray-500 mb-3">
                {adminInfo.two_fa_enabled
                  ? '两步验证已启用，登录时需要提供验证码'
                  : '启用两步验证可以大大提高账户安全性'}
              </p>
              {adminInfo.two_fa_enabled && (
                <div className="inline-flex items-center gap-2 px-3 py-1 bg-green-50 text-green-600 rounded-full text-sm border border-green-200">
                  <Shield className="w-3 h-3" /> 已启用
                </div>
              )}
            </div>
          </div>
        );

      case 'system-security':
        return (
          <div className="space-y-6 animate-fade-in">
            <div>
              <h3 className="text-lg font-semibold text-gray-900 mb-1">系统安全</h3>
              <p className="text-sm text-gray-500">配置后台安全入口路径，类似1Panel的安全入口功能</p>
            </div>

            <div className="bg-gray-50 rounded-lg p-4 border border-gray-200">
              <div className="flex items-center gap-2 mb-4">
                <Server className="w-5 h-5 text-blue-600" />
                <h4 className="font-medium text-gray-900">安全入口设置</h4>
              </div>
              
              <div className="space-y-4">
                <div className="flex items-center justify-between p-3 bg-white rounded-lg border border-gray-200">
                  <div>
                    <span className="text-gray-900 font-medium">启用安全入口</span>
                    <p className="text-xs text-gray-500 mt-1">启用后只有通过指定路径才能访问后台</p>
                  </div>
                  {renderSwitch(secureEntryEnabled, () => setSecureEntryEnabled(!secureEntryEnabled))}
                </div>

                {secureEntryEnabled && (
                  <div className="p-3 bg-white rounded-lg border border-gray-200">
                    <label className="block text-sm font-medium text-gray-700 mb-2">安全入口路径</label>
                    <Input
                      value={secureEntryPath}
                      onChange={(e) => setSecureEntryPath(e.target.value)}
                      placeholder="例如：/secure-admin-entry"
                    />
                    <p className="text-xs text-gray-500 mt-1 text-sm">
                      设置后，必须先访问 <code className="bg-gray-100 px-1 rounded">https://your-domain{secureEntryPath || '/your-path'}</code> 才能进入后台登录页。
                      访问安全入口后会设置一个验证Cookie（7天有效），之后即可正常使用后台，API请求不受影响。
                    </p>
                  </div>
                )}

                <div className="p-3 bg-amber-50 rounded-lg border border-amber-200">
                  <div className="flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5" />
                    <div className="text-sm text-amber-800">
                      <p className="font-medium">注意事项</p>
                      <ul className="list-disc list-inside mt-1 text-xs space-y-1">
                        <li>启用后请牢记安全入口路径，否则将无法访问后台</li>
                        <li>建议使用复杂且难以猜测的路径</li>
                        <li>路径区分大小写</li>
                        <li>设置后立即生效，无需重启服务</li>
                      </ul>
                    </div>
                  </div>
                </div>

                <div className="flex justify-end">
                  <Button onClick={saveSecureEntry}>保存设置</Button>
                </div>
              </div>
            </div>

            {/* 当前入口信息 */}
            <div className="bg-gray-50 rounded-lg p-4 border border-gray-200">
              <div className="flex items-center gap-2 mb-4">
                <Globe className="w-5 h-5 text-gray-600" />
                <h4 className="font-medium text-gray-900">当前入口信息</h4>
              </div>
              <div className="space-y-2 text-sm">
                <div className="flex items-center justify-between py-2 border-b border-gray-200">
                  <span className="text-gray-600">管理入口路径</span>
                  <span className="font-mono text-gray-900">{systemSettings?.admin_path || '/admin'}</span>
                </div>
                <div className="flex items-center justify-between py-2">
                  <span className="text-gray-600">管理API入口</span>
                  <span className="font-mono text-gray-900">{systemSettings?.admin_api_entry_hint || '/admin/api'}</span>
                </div>
              </div>
            </div>
          </div>
        );

      case 'geoip':
        return (
          <div className="space-y-6 animate-fade-in">
            <div>
              <h3 className="text-lg font-semibold text-gray-900 mb-1">IP信息库管理</h3>
              <p className="text-sm text-gray-500">设置GeoIP数据库的下载来源及自动更新周期</p>
            </div>

            <div className="bg-gray-50 rounded-lg p-4 border border-gray-200">
              <div className="flex items-center gap-2 mb-4">
                <Database className="w-5 h-5 text-blue-600" />
                <h4 className="font-medium text-gray-900">GeoIP 国家库设置</h4>
              </div>

              <div className="space-y-4">
                <div className="flex items-center justify-between p-3 bg-white rounded-lg border border-gray-200">
                  <div>
                    <span className="text-gray-900 font-medium">自动更新</span>
                    <p className="text-xs text-gray-500 mt-1">启用后将按设定周期自动更新数据库</p>
                  </div>
                  {renderSwitch(geoipForm.enabled, () => setGeoipForm(p => ({ ...p, enabled: !p.enabled })))}
                </div>

                <div className="p-3 bg-white rounded-lg border border-gray-200">
                  <label className="block text-sm font-medium text-gray-700 mb-2">更新周期</label>
                  <div className="grid grid-cols-4 gap-3">
                    <div>
                      <label className="block text-xs text-gray-500 mb-1">天</label>
                      <Input
                        type="number"
                        min={0}
                        value={geoipForm.interval_days}
                        onChange={(e) => setGeoipForm(p => ({ ...p, interval_days: Number(e.target.value || 0) }))}
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-gray-500 mb-1">小时</label>
                      <Input
                        type="number"
                        min={0}
                        max={23}
                        value={geoipForm.interval_hours}
                        onChange={(e) => setGeoipForm(p => ({ ...p, interval_hours: Number(e.target.value || 0) }))}
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-gray-500 mb-1">分钟</label>
                      <Input
                        type="number"
                        min={0}
                        max={59}
                        value={geoipForm.interval_minutes}
                        onChange={(e) => setGeoipForm(p => ({ ...p, interval_minutes: Number(e.target.value || 0) }))}
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-gray-500 mb-1">秒</label>
                      <Input
                        type="number"
                        min={0}
                        max={59}
                        value={geoipForm.interval_seconds}
                        onChange={(e) => setGeoipForm(p => ({ ...p, interval_seconds: Number(e.target.value || 0) }))}
                      />
                    </div>
                  </div>
                </div>

                <div className="p-3 bg-white rounded-lg border border-gray-200">
                  <label className="block text-sm font-medium text-gray-700 mb-2">下载源 URL</label>
                  <Input
                    value={geoipForm.url}
                    onChange={(e) => setGeoipForm(p => ({ ...p, url: e.target.value }))}
                    placeholder="https://your-mirror/GeoLite2-Country.mmdb"
                  />
                  <p className="text-xs text-gray-500 mt-1 text-sm">服务会把文件保存到后端 data 目录并自动热重载</p>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="p-3 bg-white rounded-lg border border-gray-200">
                    <div className="text-xs text-gray-500 mb-1">当前数据库路径</div>
                    <div className="font-mono text-sm text-gray-900 break-all">{systemSettings?.geoip_effective_db_path || '-'}</div>
                  </div>
                  <div className="p-3 bg-white rounded-lg border border-gray-200">
                    <div className="text-xs text-gray-500 mb-1">上次更新时间</div>
                    <div className="text-sm text-gray-900">{systemSettings?.geoip_last_update || '-'}</div>
                  </div>
                </div>

                {systemSettings?.geoip_last_error && (
                  <div className="p-3 bg-red-50 rounded-lg border border-red-200">
                    <div className="text-xs text-red-600 mb-1">上次错误</div>
                    <div className="text-sm text-red-700">{systemSettings.geoip_last_error}</div>
                  </div>
                )}

                <div className="flex justify-end">
                  <Button onClick={saveGeoIPSettings}>保存GeoIP设置</Button>
                </div>
              </div>
            </div>
          </div>
        );

      case 'ip-whitelist':
        return (
          <div className="space-y-6 animate-fade-in">
            <div>
              <h3 className="text-lg font-semibold text-gray-900 mb-1">白名单IP限制</h3>
              <p className="text-sm text-gray-500">限制可访问管理面板的IP地址（段），提高系统安全性</p>
            </div>

            <div className="bg-gray-50 rounded-lg p-4 border border-gray-200">
              <div className="flex items-center gap-2 mb-4">
                <Shield className="w-5 h-5 text-green-600" />
                <h4 className="font-medium text-gray-900">管理面板访问白名单</h4>
              </div>

              <form onSubmit={addGlobalWhitelist} className="space-y-3 mb-4">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <Input
                    type="text"
                    value={whitelistForm.ip}
                    onChange={(e) => setWhitelistForm({ ...whitelistForm, ip: e.target.value })}
                    placeholder="单个IP（可选）"
                  />
                  <Input
                    type="text"
                    value={whitelistForm.cidr}
                    onChange={(e) => setWhitelistForm({ ...whitelistForm, cidr: e.target.value })}
                    placeholder="CIDR（可选，如 192.168.1.0/24）"
                  />
                  <Input
                    type="text"
                    value={whitelistForm.comment}
                    onChange={(e) => setWhitelistForm({ ...whitelistForm, comment: e.target.value })}
                    placeholder="备注（可选）"
                  />
                </div>
                <Button type="submit" className="w-full">添加白名单</Button>
              </form>

              <div className="space-y-2 max-h-[300px] overflow-auto">
                {globalWhitelist.length === 0 ? (
                  <div className="text-gray-500 text-center py-8 border border-dashed border-gray-300 rounded-lg">
                    <Key className="w-8 h-8 mx-auto mb-2 text-gray-300" />
                    <p>暂无白名单规则</p>
                    <p className="text-xs mt-1">添加IP白名单可限制管理面板访问来源</p>
                  </div>
                ) : (
                  globalWhitelist.map((w) => (
                    <div key={w.id} className="flex items-center justify-between p-3 bg-white border border-gray-200 rounded-lg hover:border-gray-400 transition-colors">
                      <div className="text-sm">
                        <div className="font-mono text-gray-900">{w.cidr || w.ip}</div>
                        {w.comment && <div className="text-gray-500 text-xs mt-0.5">{w.comment}</div>}
                      </div>
                      <button
                        onClick={() => deleteGlobalWhitelist(w.id)}
                        className="px-3 py-1 bg-red-50 text-red-600 border border-red-200 rounded hover:bg-red-100 transition-colors text-xs"
                      >
                        删除
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        );

      case 'log-settings':
        return (
          <div className="space-y-6 animate-fade-in">
            <div>
              <h3 className="text-lg font-semibold text-gray-900 mb-1">日志设置</h3>
              <p className="text-sm text-gray-500">设置各类日志的保留时间，0 表示无限保留</p>
            </div>

            <div className="bg-gray-50 rounded-lg p-4 border border-gray-200">
              <div className="flex items-center gap-2 mb-4">
                <Clock className="w-5 h-5 text-blue-600" />
                <h4 className="font-medium text-gray-900">日志保留时间设置</h4>
              </div>

              <div className="space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="p-3 bg-white rounded-lg border border-gray-200">
                    <label className="block text-sm font-medium text-gray-700 mb-2">流量审计日志保留天数</label>
                    <Input
                      type="number"
                      min={0}
                      value={trafficLogRetentionDays}
                      onChange={(e) => setTrafficLogRetentionDays(Number(e.target.value))}
                    />
                  </div>
                  <div className="p-3 bg-white rounded-lg border border-gray-200">
                    <label className="block text-sm font-medium text-gray-700 mb-2">攻击日志保留天数</label>
                    <Input
                      type="number"
                      min={0}
                      value={attackLogRetentionDays}
                      onChange={(e) => setAttackLogRetentionDays(Number(e.target.value))}
                    />
                  </div>
                  <div className="p-3 bg-white rounded-lg border border-gray-200">
                    <label className="block text-sm font-medium text-gray-700 mb-2">AI研判日志保留天数</label>
                    <Input
                      type="number"
                      min={0}
                      value={aiReviewLogRetentionDays}
                      onChange={(e) => setAiReviewLogRetentionDays(Number(e.target.value))}
                    />
                  </div>
                  <div className="p-3 bg-white rounded-lg border border-gray-200">
                    <label className="block text-sm font-medium text-gray-700 mb-2">AI攻击者画像日志保留天数</label>
                    <Input
                      type="number"
                      min={0}
                      value={aiProfileLogRetentionDays}
                      onChange={(e) => setAiProfileLogRetentionDays(Number(e.target.value))}
                    />
                  </div>
                </div>

                <div className="flex justify-end">
                  <Button onClick={saveLogRetention}>保存日志设置</Button>
                </div>
              </div>
            </div>
          </div>
        );

      case 'clear-logs':
        return (
          <div className="space-y-6 animate-fade-in">
            <div>
              <h3 className="text-lg font-semibold text-gray-900 mb-1">清除日志</h3>
              <p className="text-sm text-gray-500">手动清除历史日志数据（仅可删除 D+2 之前的日志，保留最近2天数据）</p>
            </div>

            <div className="bg-gray-50 rounded-lg p-4 border border-gray-200">
              <div className="flex items-center gap-2 mb-4">
                <Trash2 className="w-5 h-5 text-red-600" />
                <h4 className="font-medium text-gray-900">日志清除</h4>
              </div>

              <form onSubmit={handleClearLogs} className="space-y-4">
                <div className="p-3 bg-white rounded-lg border border-gray-200">
                  <label className="block text-sm font-medium text-gray-700 mb-3">选择要清除的日志类型</label>
                  <div className="grid grid-cols-2 gap-3">
                    <label className="flex items-center gap-2 p-2 rounded-lg border border-gray-200 hover:bg-gray-50 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={clearLogsOptions.traffic}
                        onChange={(e) => setClearLogsOptions({ ...clearLogsOptions, traffic: e.target.checked })}
                        className="w-4 h-4 text-gray-900 rounded"
                      />
                      <span className="text-sm text-gray-700">流量审计日志</span>
                    </label>
                    <label className="flex items-center gap-2 p-2 rounded-lg border border-gray-200 hover:bg-gray-50 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={clearLogsOptions.attack}
                        onChange={(e) => setClearLogsOptions({ ...clearLogsOptions, attack: e.target.checked })}
                        className="w-4 h-4 text-gray-900 rounded"
                      />
                      <span className="text-sm text-gray-700">攻击日志</span>
                    </label>
                    <label className="flex items-center gap-2 p-2 rounded-lg border border-gray-200 hover:bg-gray-50 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={clearLogsOptions.ai_review}
                        onChange={(e) => setClearLogsOptions({ ...clearLogsOptions, ai_review: e.target.checked })}
                        className="w-4 h-4 text-gray-900 rounded"
                      />
                      <span className="text-sm text-gray-700">AI研判日志</span>
                    </label>
                    <label className="flex items-center gap-2 p-2 rounded-lg border border-gray-200 hover:bg-gray-50 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={clearLogsOptions.ai_profile}
                        onChange={(e) => setClearLogsOptions({ ...clearLogsOptions, ai_profile: e.target.checked })}
                        className="w-4 h-4 text-gray-900 rounded"
                      />
                      <span className="text-sm text-gray-700">AI攻击者画像日志</span>
                    </label>
                  </div>
                </div>

                <div className="p-3 bg-white rounded-lg border border-gray-200">
                  <label className="block text-sm font-medium text-gray-700 mb-2">管理员密码验证</label>
                  <Input
                    type="password"
                    value={clearLogsPassword}
                    onChange={(e) => setClearLogsPassword(e.target.value)}
                    placeholder="请输入管理员密码"
                  />
                </div>

                {adminInfo?.two_fa_enabled && (
                  <div className="p-3 bg-white rounded-lg border border-gray-200">
                    <label className="block text-sm font-medium text-gray-700 mb-2">2FA验证码</label>
                    <Input
                      type="text"
                      value={clearLogs2FA}
                      onChange={(e) => setClearLogs2FA(e.target.value)}
                      placeholder="请输入6位动态验证码"
                      maxLength={6}
                    />
                  </div>
                )}

                <div className="p-3 bg-amber-50 rounded-lg border border-amber-200">
                  <div className="flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5" />
                    <div className="text-sm text-amber-800">
                      <p className="font-medium">安全提示</p>
                      <ul className="list-disc list-inside mt-1 text-xs space-y-1">
                        <li>为确保安全，只能删除 D+2 之前的日志（即保留最近2天的数据）</li>
                        <li>此操作不可恢复，请谨慎操作</li>
                        <li>需要验证管理员身份才能执行</li>
                      </ul>
                    </div>
                  </div>
                </div>

                <div className="flex justify-end">
                  <Button 
                    type="submit" 
                    className="bg-red-600 hover:bg-red-700"
                    disabled={clearingLogs}
                  >
                    {clearingLogs ? '清除中...' : '确认清除'}
                  </Button>
                </div>
              </form>
            </div>
          </div>
        );

      case 'about':
        return (
          <div className="space-y-6 animate-fade-in">
            <div>
              <h3 className="text-lg font-semibold text-gray-900 mb-1">系统版本信息</h3>
              <p className="text-sm text-gray-500">查看当前系统版本、构建信息及法律声明</p>
            </div>

            <div className="bg-gray-50 rounded-lg p-4 border border-gray-200">
              <div className="flex items-center gap-2 mb-4">
                <Info className="w-5 h-5 text-blue-600" />
                <h4 className="font-medium text-gray-900">版本信息</h4>
              </div>

              <div className="space-y-3">
                <div className="flex items-center justify-between py-2 border-b border-gray-200">
                  <span className="text-gray-600">系统版本</span>
                  <span className="font-mono text-gray-900">v{SYSTEM_VERSION}</span>
                </div>
                <div className="flex items-center justify-between py-2 border-b border-gray-200">
                  <span className="text-gray-600">构建号</span>
                  <span className="font-mono text-gray-900">{BUILD_NUMBER}</span>
                </div>
                <div className="flex items-center justify-between py-2">
                  <span className="text-gray-600">运行环境</span>
                  <span className="text-gray-900">Go + React + TypeScript</span>
                </div>
              </div>
            </div>

            <div className="bg-gray-50 rounded-lg p-4 border border-gray-200">
              <div className="flex items-center gap-2 mb-4">
                <FileText className="w-5 h-5 text-gray-600" />
                <h4 className="font-medium text-gray-900">法律信息</h4>
              </div>

              <div className="space-y-4 text-sm text-gray-600">
                <div>
                  <h5 className="font-medium text-gray-900 mb-2">版权声明</h5>
                  <p>Copyright © 2024-2026 AegisWAF Team. All rights reserved.</p>
                </div>
                <div>
                  <h5 className="font-medium text-gray-900 mb-2">许可协议</h5>
                  <p>本软件受适用的开源许可协议保护。未经授权，不得将本软件用于商业用途或进行二次分发。</p>
                </div>
                <div>
                  <h5 className="font-medium text-gray-900 mb-2">免责声明</h5>
                  <p>本软件按"原样"提供，不提供任何形式的明示或暗示担保。使用本软件产生的任何风险由用户自行承担。</p>
                </div>
                <div>
                  <h5 className="font-medium text-gray-900 mb-2">第三方组件</h5>
                  <p>本软件使用了多个开源组件，包括但不限于：React、Tailwind CSS、Gin、GORM 等。这些组件受各自的开源许可协议约束。</p>
                </div>
              </div>
            </div>
          </div>
        );

      default:
        return null;
    }
  };

  return (
    <div className="space-y-6 animate-fade-in">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-gray-900">系统设置</h1>
        <p className="text-gray-500 mt-1 text-sm">管理系统安全、管理员账户与全局配置</p>
      </div>

      <div className="flex gap-6">
        {/* 左侧导航栏 */}
        <div className="w-56 shrink-0">
          <nav className="bg-white rounded-lg border border-gray-200 overflow-hidden">
            {tabs.map((tab) => {
              const Icon = tab.icon;
              const isActive = activeTab === tab.key;
              return (
                <button
                  key={tab.key}
                  onClick={() => setActiveTab(tab.key)}
                  className={`w-full flex items-center gap-3 px-4 py-3 text-left text-sm font-medium transition-colors border-b border-gray-100 last:border-b-0 ${
                    isActive
                      ? 'bg-gray-900 text-white'
                      : 'text-gray-600 hover:bg-gray-50 hover:text-gray-900'
                  }`}
                >
                  <Icon className="w-4 h-4" />
                  {tab.label}
                </button>
              );
            })}
          </nav>
        </div>

        {/* 右侧内容区 */}
        <div className="flex-1 bg-white rounded-lg border border-gray-200 p-6">
          {renderContent()}
        </div>
      </div>

      {/* 修改密码模态框 */}
      {showPasswordModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="w-full max-w-md p-6 bg-white border border-gray-200 rounded-xl shadow-2xl">
            <h2 className="text-xl font-bold mb-6 text-gray-900">修改密码</h2>
            <form onSubmit={handleChangePassword} className="space-y-5">
              <div>
                <label className="block mb-2 text-sm font-medium text-gray-500">当前密码</label>
                <input
                  type="password"
                  value={passwordData.old_password}
                  onChange={(e) => setPasswordData({ ...passwordData, old_password: e.target.value })}
                  className="input-field"
                  required
                />
              </div>
              <div>
                <label className="block mb-2 text-sm font-medium text-gray-500">新密码</label>
                <input
                  type="password"
                  value={passwordData.new_password}
                  onChange={(e) => setPasswordData({ ...passwordData, new_password: e.target.value })}
                  className="input-field"
                  required
                />
              </div>
              <div>
                <label className="block mb-2 text-sm font-medium text-gray-500">确认新密码</label>
                <input
                  type="password"
                  value={passwordData.confirm_password}
                  onChange={(e) => setPasswordData({ ...passwordData, confirm_password: e.target.value })}
                  className="input-field"
                  required
                />
              </div>
              <div className="flex gap-3 pt-2">
                <button
                  type="submit"
                  className="flex-1 btn-primary"
                >
                  确认修改
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowPasswordModal(false);
                    setPasswordData({ old_password: '', new_password: '', confirm_password: '' });
                  }}
                  className="flex-1 btn-secondary"
                >
                  取消
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* 修改用户名模态框 */}
      {showUsernameModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="w-full max-w-md p-6 bg-white border border-gray-200 rounded-xl shadow-2xl">
            <h2 className="text-xl font-bold mb-6 text-gray-900">修改用户名</h2>
            <form onSubmit={handleChangeUsername} className="space-y-5">
              <div>
                <label className="block mb-2 text-sm font-medium text-gray-500">当前用户名</label>
                <input
                  type="text"
                  value={adminInfo?.username || ''}
                  className="input-field bg-gray-50"
                  disabled
                />
              </div>
              <div>
                <label className="block mb-2 text-sm font-medium text-gray-500">新用户名</label>
                <input
                  type="text"
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  className="input-field"
                  required
                />
              </div>
              <div>
                <label className="block mb-2 text-sm font-medium text-gray-500">验证密码</label>
                <input
                  type="password"
                  value={usernamePassword}
                  onChange={(e) => setUsernamePassword(e.target.value)}
                  className="input-field"
                  required
                />
              </div>
              <div className="flex gap-3 pt-2">
                <button
                  type="submit"
                  className="flex-1 btn-primary"
                >
                  确认修改
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowUsernameModal(false);
                    setNewUsername('');
                    setUsernamePassword('');
                  }}
                  className="flex-1 btn-secondary"
                >
                  取消
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* 2FA设置模态框 */}
      {show2FAModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="w-full max-w-md p-6 bg-white border border-gray-200 rounded-xl shadow-2xl">
            <h2 className="text-xl font-bold mb-6 text-gray-900">启用两步验证</h2>
            <div className="space-y-6 animate-fade-in">
              <p className="text-sm text-gray-500">
                请使用Google Authenticator或其他TOTP应用扫描下方二维码
              </p>
              {qrUrl && (
                <div className="flex justify-center p-4 bg-white rounded-lg border border-gray-200">
                  <img src={qrUrl} alt="2FA QR Code" className="w-48 h-48" />
                </div>
              )}
              <button
                onClick={() => {
                  setShow2FAModal(false);
                  setQrUrl('');
                }}
                className="w-full btn-primary"
              >
                完成
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
