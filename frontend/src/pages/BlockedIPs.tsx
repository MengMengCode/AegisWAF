import { useEffect, useState } from 'react';
import { X, Search, RefreshCw } from 'lucide-react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { Card, CardContent } from '../components/ui/card';
import { useDialog } from '../components/ui/dialogProvider';
import { useToast } from '../components/ui/toast';
import { getCountryName, getCountryFlag } from '../lib/countryFlag';

interface Site {
  id: number;
  domain: string;
}

interface IPBlockRecord {
  id: number;
  rule_id: number;
  rule_name: string;
  ip: string;
  country: string;
  reason: string;
  site_id: number;
  permanent: boolean;
  expires_at: string;
  unblocked: boolean;
  created_at: string;
  path: string;
  ray_id: string;
}

export default function BlockedIPs() {
  const dialog = useDialog();
  const toast = useToast();

  const [records, setRecords] = useState<IPBlockRecord[]>([]);
  const [sites, setSites] = useState<Site[]>([]);
  const [loading, setLoading] = useState(true);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [filter, setFilter] = useState<'all' | 'active' | 'expired' | 'unblocked'>('active');
  const [searchIP, setSearchIP] = useState('');
  const [searchSiteID, setSearchSiteID] = useState<number>(0);

  const [showActionModal, setShowActionModal] = useState(false);
  const [selectedRecord, setSelectedRecord] = useState<IPBlockRecord | null>(null);
  const [actionDuration, setActionDuration] = useState(3600);

  const [showManualBlockModal, setShowManualBlockModal] = useState(false);
  const [manualBlockIP, setManualBlockIP] = useState('');
  const [manualBlockReason, setManualBlockReason] = useState('');
  const [manualBlockDuration, setManualBlockDuration] = useState(3600);
  const [manualBlockSiteID, setManualBlockSiteID] = useState(0);

  // 加载封禁记录
  const loadRecords = async (p = 1) => {
    setLoading(true);
    try {
      let url = `/ip-restrictions/blocked?page=${p}&page_size=20`;
      if (filter !== 'all') {
        url += `&status=${filter}`;
      }
      if (searchIP.trim()) {
        url += `&ip=${encodeURIComponent(searchIP.trim())}`;
      }
      if (searchSiteID > 0) {
        url += `&site_id=${searchSiteID}`;
      }
      const res = await api.get<any, { data: IPBlockRecord[]; total: number }>(url);
      setRecords(res.data || []);
      setTotal(res.total || 0);
      setPage(p);
    } catch {
      setRecords([]);
      setTotal(0);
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
    loadSites();
    loadRecords();
  }, []);

  useEffect(() => {
    loadRecords(1);
  }, [filter]);

  // 获取站点名称
  const getSiteName = (siteId: number) => {
    if (siteId === 0) return '全局';
    const site = sites.find((s) => s.id === siteId);
    return site ? site.domain : `站点#${siteId}`;
  };

  // 获取封禁状态标签
  const getBlockStatus = (record: IPBlockRecord) => {
    if (record.unblocked) {
      return { text: '已解封', className: 'bg-gray-100 text-gray-600' };
    }
    if (record.permanent) {
      return { text: '永久封禁', className: 'bg-red-100 text-red-700' };
    }
    const expiresAt = new Date(record.expires_at);
    if (expiresAt <= new Date()) {
      return { text: '已过期', className: 'bg-yellow-100 text-yellow-700' };
    }
    return { text: '封禁中', className: 'bg-orange-100 text-orange-700' };
  };

  // 打开修改封禁时长弹窗
  const openActionModal = (record: IPBlockRecord) => {
    setSelectedRecord(record);
    setActionDuration(3600);
    setShowActionModal(true);
  };

  // 更新封禁时长
  const updateBlockDuration = async () => {
    if (!selectedRecord) return;
    try {
      await api.put(`/ip-restrictions/blocked/${selectedRecord.id}`, {
        block_duration: actionDuration,
      });
      toast.success('封禁时长已更新');
      setShowActionModal(false);
      loadRecords(page);
    } catch (error: any) {
      toast.error(error?.response?.data?.error || '操作失败');
    }
  };

  // 解封IP
  const unblockIP = async (record: IPBlockRecord) => {
    const confirmed = await dialog.confirm({
      title: '确认解封',
      message: `确定要解封 IP ${record.ip} 吗？`,
    });
    if (!confirmed) return;
    try {
      await api.put(`/ip-restrictions/blocked/${record.id}/unblock`);
      loadRecords(page);
    } catch (error: any) {
      toast.error(error?.response?.data?.error || '操作失败');
    }
  };

  // 手动封禁IP
  const handleManualBlock = async () => {
    if (!manualBlockIP.trim()) {
      toast.warning('请输入IP地址');
      return;
    }
    try {
      await api.post('/ip-restrictions/blocked', {
        ip: manualBlockIP.trim(),
        reason: manualBlockReason.trim() || '手动封禁',
        site_id: manualBlockSiteID,
        block_duration: manualBlockDuration,
      });
      toast.success('IP已封禁');
      setShowManualBlockModal(false);
      setManualBlockIP('');
      setManualBlockReason('');
      setManualBlockDuration(3600);
      setManualBlockSiteID(0);
      loadRecords(1);
    } catch (error: any) {
      toast.error(error?.response?.data?.error || '封禁失败');
    }
  };

  // 搜索
  const handleSearch = () => {
    loadRecords(1);
  };

  // 计算剩余时间
  const getRemainingTime = (record: IPBlockRecord) => {
    if (record.unblocked || record.permanent) return '';
    const expiresAt = new Date(record.expires_at);
    const now = new Date();
    if (expiresAt <= now) return '';
    const diff = expiresAt.getTime() - now.getTime();
    const hours = Math.floor(diff / (1000 * 60 * 60));
    const minutes = Math.floor((diff % (1000 * 60 * 60)) / (1000 * 60));
    if (hours > 24) {
      return `${Math.floor(hours / 24)}天${hours % 24}小时后`;
    }
    if (hours > 0) {
      return `${hours}小时${minutes}分钟后`;
    }
    return `${minutes}分钟后`;
  };

  return (
    <div className="space-y-6 animate-fade-in">
      {/* 页面标题 */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-gray-100 rounded-lg">
            <svg className="w-6 h-6 text-gray-600" viewBox="0 0 1024 1024" fill="currentColor">
              <path d="M858.453333 315.306667l-149.76-149.76A128 128 0 0 0 618.24 128h-213.333333a128 128 0 0 0-90.453334 37.546667L165.546667 315.306667A128 128 0 0 0 128 405.76v213.333333a128 128 0 0 0 37.546667 90.453334l149.76 149.76a128 128 0 0 0 90.453333 36.693333h213.333333a128 128 0 0 0 90.453334-37.546667l149.76-149.76a128 128 0 0 0 36.693333-90.453333v-213.333333a128 128 0 0 0-37.546667-89.6zM213.333333 618.24v-213.333333a42.666667 42.666667 0 0 1 12.373334-29.866667l150.186666-149.333333a42.666667 42.666667 0 0 1 29.866667-12.373334h213.333333a42.666667 42.666667 0 0 1 29.866667 12.373334l48.64 48.64-422.4 422.4-49.493333-48.64a42.666667 42.666667 0 0 1-12.373334-29.866667z m597.333334 0a42.666667 42.666667 0 0 1-12.373334 29.866667l-150.186666 150.186666a42.666667 42.666667 0 0 1-29.866667 12.373334h-213.333333a42.666667 42.666667 0 0 1-29.866667-12.373334l-47.786667-48.64 422.4-422.4 48.64 48.64a42.666667 42.666667 0 0 1 12.373334 29.866667z" />
            </svg>
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-gray-900">封禁记录</h1>
            <p className="text-gray-500 mt-1">查看和管理触发IP限制规则的封禁记录，可对封禁进行人工判决</p>
          </div>
        </div>
        <Button onClick={() => setShowManualBlockModal(true)} className="flex items-center gap-2">
          手动封禁
        </Button>
      </div>

      {/* 筛选条件 */}
      <Card>
        <CardContent className="py-4">
          <div className="flex flex-wrap items-center gap-4">
            <div className="flex items-center gap-2">
              <label className="text-sm text-gray-600 whitespace-nowrap">状态：</label>
              <select
                value={filter}
                onChange={(e) => setFilter(e.target.value as any)}
                className="rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm"
              >
                <option value="active">封禁中</option>
                <option value="expired">已过期</option>
                <option value="unblocked">已解封</option>
                <option value="all">全部</option>
              </select>
            </div>
            <div className="flex items-center gap-2">
              <label className="text-sm text-gray-600 whitespace-nowrap">站点：</label>
              <select
                value={searchSiteID}
                onChange={(e) => setSearchSiteID(Number(e.target.value))}
                className="rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm"
              >
                <option value={0}>全部站点</option>
                {sites.map((site) => (
                  <option key={site.id} value={site.id}>{site.domain}</option>
                ))}
              </select>
            </div>
            <div className="flex items-center gap-2 flex-1 min-w-[200px]">
              <Input
                value={searchIP}
                onChange={(e) => setSearchIP(e.target.value)}
                placeholder="搜索IP地址..."
                className="max-w-xs"
                onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
              />
              <Button variant="outline" size="sm" onClick={handleSearch}>
                <Search className="w-4 h-4" />
              </Button>
            </div>
            <Button variant="outline" size="sm" onClick={() => loadRecords(page)}>
              <RefreshCw className="w-4 h-4" />
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* 封禁记录列表 */}
      <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-gray-200">
          <h3 className="font-semibold text-gray-900">封禁记录列表</h3>
        </div>
        <div>
          {loading ? (
            <div className="text-center py-8 text-gray-500">加载中...</div>
          ) : records.length === 0 ? (
            <div className="text-center py-12 text-gray-500">
              <svg className="w-12 h-12 mx-auto mb-4 opacity-30" viewBox="0 0 1024 1024" fill="currentColor">
                <path d="M858.453333 315.306667l-149.76-149.76A128 128 0 0 0 618.24 128h-213.333333a128 128 0 0 0-90.453334 37.546667L165.546667 315.306667A128 128 0 0 0 128 405.76v213.333333a128 128 0 0 0 37.546667 90.453334l149.76 149.76a128 128 0 0 0 90.453333 36.693333h213.333333a128 128 0 0 0 90.453334-37.546667l149.76-149.76a128 128 0 0 0 36.693333-90.453333v-213.333333a128 128 0 0 0-37.546667-89.6zM213.333333 618.24v-213.333333a42.666667 42.666667 0 0 1 12.373334-29.866667l150.186666-149.333333a42.666667 42.666667 0 0 1 29.866667-12.373334h213.333333a42.666667 42.666667 0 0 1 29.866667 12.373334l48.64 48.64-422.4 422.4-49.493333-48.64a42.666667 42.666667 0 0 1-12.373334-29.866667z m597.333334 0a42.666667 42.666667 0 0 1-12.373334 29.866667l-150.186666 150.186666a42.666667 42.666667 0 0 1-29.866667 12.373334h-213.333333a42.666667 42.666667 0 0 1-29.866667-12.373334l-47.786667-48.64 422.4-422.4 48.64 48.64a42.666667 42.666667 0 0 1 12.373334 29.866667z" />
              </svg>
              <p>暂无封禁记录</p>
            </div>
          ) : (
            <>
              <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
                <table className="w-full text-xs">
                  <thead className="bg-gray-50 border-b border-gray-200 sticky top-0 z-10">
                    <tr>
                      <th className="text-left px-2 py-2 font-medium text-gray-600">IP / 国家</th>
                      <th className="text-left px-2 py-2 font-medium text-gray-600">触发规则</th>
                      <th className="text-left px-2 py-2 font-medium text-gray-600">封禁原因</th>
                      <th className="text-left px-2 py-2 font-medium text-gray-600">访问路径</th>
                      <th className="text-left px-2 py-2 font-medium text-gray-600">RayID</th>
                      <th className="text-left px-2 py-2 font-medium text-gray-600">站点</th>
                      <th className="text-left px-2 py-2 font-medium text-gray-600">时间</th>
                      <th className="text-left px-2 py-2 font-medium text-gray-600">状态</th>
                      <th className="text-right px-2 py-2 font-medium text-gray-600">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-gray-100">
                    {records.map((record) => {
                      const status = getBlockStatus(record);
                      const remaining = getRemainingTime(record);
                      return (
                        <tr key={record.id} className="hover:bg-gray-50 transition-colors">
                          <td className="px-2 py-1.5">
                            <div className="font-mono text-gray-900">{record.ip}</div>
                            {record.country && (
                              <div className="text-gray-500 flex items-center gap-1">
                                <span>{getCountryFlag(record.country)}</span>
                                <span>{getCountryName(record.country)}</span>
                              </div>
                            )}
                          </td>
                          <td className="px-2 py-1.5 text-gray-600">{record.rule_name}</td>
                          <td className="px-2 py-1.5 max-w-xs">
                            <div className="text-gray-600 truncate" title={record.reason}>
                              {record.reason || '-'}
                            </div>
                          </td>
                          <td className="px-2 py-1.5">
                            <div className="font-mono text-gray-600 truncate max-w-40" title={record.path}>
                              {record.path || '-'}
                            </div>
                          </td>
                          <td className="px-2 py-1.5">
                            <div className="font-mono text-gray-500">{record.ray_id || '-'}</div>
                          </td>
                          <td className="px-2 py-1.5 text-gray-600">{getSiteName(record.site_id)}</td>
                          <td className="px-2 py-1.5 text-gray-500 whitespace-nowrap">
                            {record.created_at}
                          </td>
                          <td className="px-2 py-1.5">
                            <span className={`px-2 py-1 rounded text-xs font-medium ${status.className}`}>
                              {status.text}
                            </span>
                            {remaining && (
                              <div className="text-gray-400 mt-0.5">{remaining}解封</div>
                            )}
                          </td>
                          <td className="px-2 py-1.5 text-right">
                            <div className="flex items-center justify-end gap-1">
                              {!record.unblocked && (
                                <>
                                  <button
                                    onClick={() => openActionModal(record)}
                                    className="px-2 py-1 text-xs bg-gray-100 text-gray-700 hover:bg-gray-200 rounded"
                                  >
                                    修改时长
                                  </button>
                                  <button
                                    onClick={() => unblockIP(record)}
                                    className="px-2 py-1 text-xs bg-green-100 text-green-700 hover:bg-green-200 rounded"
                                  >
                                    解封
                                  </button>
                                </>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              {/* 分页 */}
              {total > 20 && (
                <div className="flex items-center justify-between mt-4 px-2">
                  <div className="text-sm text-gray-500">共 {total} 条记录</div>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={page <= 1}
                      onClick={() => loadRecords(page - 1)}
                    >
                      上一页
                    </Button>
                    <span className="text-sm text-gray-600">
                      第 {page} 页 / 共 {Math.ceil(total / 20)} 页
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={page >= Math.ceil(total / 20)}
                      onClick={() => loadRecords(page + 1)}
                    >
                      下一页
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {/* 修改封禁时长弹窗 */}
      {showActionModal && selectedRecord && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-white rounded-lg w-full max-w-md">
            <div className="flex items-center justify-between px-6 py-4 border-b border-gray-200">
              <h2 className="text-lg font-bold text-gray-900">修改封禁时长</h2>
              <button
                onClick={() => setShowActionModal(false)}
                className="p-2 text-gray-400 hover:text-gray-600 hover:bg-gray-100 rounded-lg"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="px-6 py-4 space-y-4">
              <div className="bg-gray-50 p-3 rounded-lg space-y-2">
                <div className="flex justify-between">
                  <span className="text-sm text-gray-500">IP 地址</span>
                  <span className="font-mono text-gray-900">{selectedRecord.ip}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-sm text-gray-500">触发规则</span>
                  <span className="text-gray-900">{selectedRecord.rule_name}</span>
                </div>
              </div>
              <div>
                <label className="block text-sm font-medium text-gray-700 mb-2">新的封禁时长</label>
                <select
                  value={actionDuration}
                  onChange={(e) => setActionDuration(Number(e.target.value))}
                  className="w-full rounded-md border border-gray-300 bg-white px-3 py-2 text-sm"
                >
                  <option value={300}>5 分钟</option>
                  <option value={900}>15 分钟</option>
                  <option value={1800}>30 分钟</option>
                  <option value={3600}>1 小时</option>
                  <option value={7200}>2 小时</option>
                  <option value={21600}>6 小时</option>
                  <option value={43200}>12 小时</option>
                  <option value={86400}>1 天</option>
                  <option value={259200}>3 天</option>
                  <option value={604800}>7 天</option>
                  <option value={2592000}>30 天</option>
                  <option value={0}>永久</option>
                </select>
              </div>
            </div>
            <div className="flex justify-end gap-3 px-6 py-4 border-t border-gray-200 bg-gray-50">
              <Button variant="outline" onClick={() => setShowActionModal(false)}>
                取消
              </Button>
              <Button onClick={updateBlockDuration}>确定</Button>
            </div>
          </div>
        </div>
      )}

      {/* 手动封禁弹窗 */}
      {showManualBlockModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className="bg-white rounded-lg w-full max-w-md">
            <div className="flex items-center justify-between px-6 py-4 border-b border-gray-200">
              <h2 className="text-lg font-bold text-gray-900">手动封禁IP</h2>
              <button
                onClick={() => setShowManualBlockModal(false)}
                className="p-2 text-gray-400 hover:text-gray-600 hover:bg-gray-100 rounded-lg"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="px-6 py-4 space-y-4">
              <div>
                <label className="block text-sm font-medium text-gray-700 mb-1">
                  IP 地址 <span className="text-red-500">*</span>
                </label>
                <Input
                  value={manualBlockIP}
                  onChange={(e) => setManualBlockIP(e.target.value)}
                  placeholder="例如：192.168.1.100 或 192.168.1.0/24"
                />
              </div>
              <div>
                <label className="block text-sm font-medium text-gray-700 mb-1">封禁原因</label>
                <Input
                  value={manualBlockReason}
                  onChange={(e) => setManualBlockReason(e.target.value)}
                  placeholder="例如：恶意扫描"
                />
              </div>
              <div>
                <label className="block text-sm font-medium text-gray-700 mb-1">适用站点</label>
                <select
                  value={manualBlockSiteID}
                  onChange={(e) => setManualBlockSiteID(Number(e.target.value))}
                  className="w-full rounded-md border border-gray-300 bg-white px-3 py-2 text-sm"
                >
                  <option value={0}>全局（所有站点）</option>
                  {sites.map((site) => (
                    <option key={site.id} value={site.id}>{site.domain}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-sm font-medium text-gray-700 mb-1">封禁时长</label>
                <select
                  value={manualBlockDuration}
                  onChange={(e) => setManualBlockDuration(Number(e.target.value))}
                  className="w-full rounded-md border border-gray-300 bg-white px-3 py-2 text-sm"
                >
                  <option value={300}>5 分钟</option>
                  <option value={900}>15 分钟</option>
                  <option value={1800}>30 分钟</option>
                  <option value={3600}>1 小时</option>
                  <option value={7200}>2 小时</option>
                  <option value={21600}>6 小时</option>
                  <option value={43200}>12 小时</option>
                  <option value={86400}>1 天</option>
                  <option value={259200}>3 天</option>
                  <option value={604800}>7 天</option>
                  <option value={2592000}>30 天</option>
                  <option value={0}>永久</option>
                </select>
              </div>
            </div>
            <div className="flex justify-end gap-3 px-6 py-4 border-t border-gray-200 bg-gray-50">
              <Button variant="outline" onClick={() => setShowManualBlockModal(false)}>
                取消
              </Button>
              <Button onClick={handleManualBlock}>封禁</Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
