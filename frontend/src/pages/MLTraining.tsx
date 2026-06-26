import { useEffect, useState } from 'react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import Loading from '../components/Loading';
import { Trash2, RefreshCw, Download, ChevronLeft, ChevronRight } from 'lucide-react';
import { getCountryFlag, getCountryName } from '../lib/countryFlag';
import { useToast } from '../components/ui/toast';

interface TrainingSample {
  id: number;
  created_at: string;
  source_type: string;
  source_id: number;
  site_id: number;
  site_domain: string;
  ray_id: string;
  source_ip: string;
  source_country: string;
  method: string;
  path: string;
  query_string: string;
  user_agent: string;
  label: string;
  is_high_quality: boolean;
  label_source: string;
  attack_type: string;
  used_in_training: boolean;
  training_version: string;
}

interface TrainingDataStats {
  total: number;
  attack_samples: number;
  normal_samples: number;
  high_quality_samples: number;
  sources: Record<string, number>;
}

interface ModelStatus {
  lgb_loaded: boolean;
  if_loaded: boolean;
  lr_loaded: boolean;
  scaler_loaded: boolean;
  model_version: string | null;
  last_trained_at: string | null;
  training_samples: number;
  feature_count: number;
}

interface MLWAFConfig {
  auto_train_enabled: boolean;
  train_interval_hours: number;
  min_samples_for_train: number;
}

interface TrainingChart {
  name: string;
  available: boolean;
  url: string | null;
  description: string;
}

export default function MLTraining() {
  const toast = useToast();
  const [loading, setLoading] = useState(true);
  const [samples, setSamples] = useState<TrainingSample[]>([]);
  const [trainingStats, setTrainingStats] = useState<TrainingDataStats | null>(null);
  const [status, setStatus] = useState<ModelStatus | null>(null);
  const [config, setConfig] = useState<MLWAFConfig | null>(null);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize] = useState(20);
  
  // 筛选条件
  const [filterLabel, setFilterLabel] = useState('');
  const [filterSourceType, setFilterSourceType] = useState('');
  const [filterHighQuality, setFilterHighQuality] = useState('');
  const [filterUsed, setFilterUsed] = useState('');
  
  // 批量选择
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [batchLoading, setBatchLoading] = useState(false);
  
  // 训练状态
  const [training, setTraining] = useState(false);
  const [trainResult, setTrainResult] = useState<{ success: boolean; message: string } | null>(null);
  const [saving, setSaving] = useState(false);
  
  // 训练图表
  const [trainingCharts, setTrainingCharts] = useState<TrainingChart[]>([]);
  const [chartsLoading, setChartsLoading] = useState(false);
  const [selectedChart, setSelectedChart] = useState<string | null>(null);
  const [chartImageUrl, setChartImageUrl] = useState<string | null>(null);
  const [chartImageLoading, setChartImageLoading] = useState(false);
  const [chartError, setChartError] = useState<string | null>(null);
  const [chartModalOpen, setChartModalOpen] = useState(false);

  useEffect(() => {
    loadData();
  }, []);

  useEffect(() => {
    loadSamples();
  }, [page, filterLabel, filterSourceType, filterHighQuality, filterUsed]);

  const loadData = async () => {
    setLoading(true);
    try {
      await Promise.all([loadTrainingStats(), loadConfig(), loadStatus(), loadTrainingCharts()]);
    } finally {
      setLoading(false);
    }
  };

  const loadTrainingStats = async () => {
    try {
      // 从 ML 服务获取实际训练数据统计
      const res = await api.get('/ai/ml-waf/train/stats');
      setTrainingStats(res.data || res);
    } catch {
      // ignore
    }
  };

  const loadStatus = async () => {
    try {
      const res = await api.get('/ai/ml-waf/status');
      setStatus(res.data || res);
    } catch {
      // ignore
    }
  };

  const loadConfig = async () => {
    try {
      const res = await api.get('/ai/ml-waf/db-config');
      const data = res.data || res;
      setConfig({
        auto_train_enabled: data.auto_train_enabled,
        train_interval_hours: data.train_interval_hours,
        min_samples_for_train: data.min_samples_for_train,
      });
    } catch {
      setConfig({
        auto_train_enabled: false,
        train_interval_hours: 24,
        min_samples_for_train: 1000,
      });
    }
  };

  const loadTrainingCharts = async () => {
    setChartsLoading(true);
    try {
      const res = await api.get('/ai/ml-waf/train/charts');
      const data = res.data || res;
      const charts = data.charts || [];
      setTrainingCharts(charts);
      const firstAvailable = charts.find((c: TrainingChart) => c.available);
      if (firstAvailable) {
        setSelectedChart(firstAvailable.name);
      }
    } catch {
      // ignore
    } finally {
      setChartsLoading(false);
    }
  };

  const loadChartImage = async (chartName: string) => {
    setChartImageLoading(true);
    setChartImageUrl(null);
    setChartError(null);
    try {
      const token = localStorage.getItem('token');
      if (!token) {
        setChartError('未登录');
        return;
      }
      const response = await fetch(`/admin/api/ai/ml-waf/train/charts/${chartName}`, {
        headers: { 'Authorization': `Bearer ${token}`, 'Accept': 'image/png' }
      });
      if (!response.ok) {
        setChartError(response.status === 404 ? '图表尚未生成' : `加载失败 (${response.status})`);
        return;
      }
      const blob = await response.blob();
      setChartImageUrl(URL.createObjectURL(blob));
    } catch {
      setChartError('网络错误');
    } finally {
      setChartImageLoading(false);
    }
  };

  const handleSelectChart = (chartName: string) => {
    setSelectedChart(chartName);
    loadChartImage(chartName);
  };

  const loadSamples = async () => {
    try {
      const params: Record<string, unknown> = { page, page_size: pageSize };
      if (filterLabel) params.label = filterLabel;
      if (filterSourceType) params.source_type = filterSourceType;
      if (filterHighQuality) params.is_high_quality = filterHighQuality;
      if (filterUsed) params.used_in_training = filterUsed;
      
      const res = await api.get<any, { data: TrainingSample[]; total: number }>('/ai/ml-waf/training-samples', { params });
      setSamples(res.data || []);
      setTotal(res.total || 0);
      setSelectedIds(new Set());
    } catch {
      // ignore
    }
  };

  const deleteSample = async (id: number) => {
    if (!confirm('确定删除该样本？')) return;
    try {
      await api.delete(`/ai/ml-waf/training-samples/${id}`);
      loadSamples();
      loadTrainingStats();
    } catch {
      toast.error('删除失败');
    }
  };

  const batchDelete = async () => {
    if (selectedIds.size === 0) return;
    if (!confirm(`确定删除选中的 ${selectedIds.size} 条样本？`)) return;
    
    setBatchLoading(true);
    try {
      await api.post('/ai/ml-waf/training-samples/batch-delete', { ids: Array.from(selectedIds) });
      loadSamples();
      loadTrainingStats();
    } catch {
      toast.error('删除失败');
    } finally {
      setBatchLoading(false);
    }
  };

  const clearSamples = async (type: 'all' | 'used' | 'low_quality') => {
    const messages = {
      all: '确定清空所有训练样本？此操作不可恢复！',
      used: '确定清除已用于训练的样本？',
      low_quality: '确定清除低质量样本？',
    };
    if (!confirm(messages[type])) return;
    
    setBatchLoading(true);
    try {
      const req = {
        clear_all: type === 'all',
        clear_used: type === 'used',
        clear_low_quality: type === 'low_quality',
      };
      await api.post('/ai/ml-waf/training-samples/clear', req);
      loadSamples();
      loadTrainingStats();
    } catch {
      toast.error('清除失败');
    } finally {
      setBatchLoading(false);
    }
  };

  const toggleSelect = (id: number) => {
    const newSet = new Set(selectedIds);
    if (newSet.has(id)) newSet.delete(id);
    else newSet.add(id);
    setSelectedIds(newSet);
  };

  const toggleSelectAll = () => {
    if (selectedIds.size === samples.length) setSelectedIds(new Set());
    else setSelectedIds(new Set(samples.map(s => s.id)));
  };

  const saveConfig = async () => {
    if (!config) return;
    setSaving(true);
    try {
      await api.put('/ai/ml-waf/db-config', config);
      toast.success('保存成功');
    } catch (e: unknown) {
      const err = e as { response?: { data?: { error?: string } }; message?: string };
      toast.error('保存失败: ' + (err.response?.data?.error || err.message));
    } finally {
      setSaving(false);
    }
  };

  const triggerTraining = async (force: boolean) => {
    setTraining(true);
    setTrainResult(null);
    try {
      await api.post('/ai/ml-waf/train', { force });
      
      const pollInterval = setInterval(async () => {
        try {
          const statusRes = await api.get('/ai/ml-waf/train/status');
          const s = statusRes.data || statusRes;
          
          if (!s.training) {
            clearInterval(pollInterval);
            setTraining(false);
            
            if (s.error) {
              setTrainResult({ success: false, message: s.error });
            } else {
              setTrainResult({ success: true, message: '训练完成' });
              loadData();
            }
          }
        } catch {
          // continue polling
        }
      }, 3000);
      
      setTimeout(() => {
        clearInterval(pollInterval);
        if (training) {
          setTraining(false);
          setTrainResult({ success: false, message: '训练超时' });
        }
      }, 5 * 60 * 1000);
    } catch (e: unknown) {
      const err = e as { response?: { data?: { error?: string } }; message?: string };
      setTrainResult({ success: false, message: err.response?.data?.error || err.message || '训练失败' });
      setTraining(false);
    }
  };

  const exportSamples = async () => {
    try {
      const res = await api.get('/ai/ml-waf/training-samples/export', {
        params: { high_quality: 'true', limit: 50000 },
      });
      const data = res.data || res;
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `training_samples_${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      toast.error('导出失败');
    }
  };

  const getLabelBadge = (label: string) => {
    if (label === 'attack') return <span className="px-1.5 py-0.5 text-xs rounded bg-red-100 text-red-700">攻击</span>;
    return <span className="px-1.5 py-0.5 text-xs rounded bg-green-100 text-green-700">正常</span>;
  };

  const getSourceTypeName = (type: string) => {
    const names: Record<string, string> = {
      attack_log: '攻击日志', traffic_log: '流量日志', ml_detection: 'ML检测',
      ai_review: 'AI研判', human_label: '人工标注', pow_verified: 'POW验证',
    };
    return names[type] || type;
  };

  const getLabelSourceName = (source: string) => {
    const names: Record<string, string> = { rule: '规则匹配', ai: 'AI判定', human: '人工标注' };
    return names[source] || source;
  };

  const totalPages = Math.ceil(total / pageSize);

  if (loading) return <Loading />;

  return (
    <div className="space-y-6 animate-fade-in">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">模型训练</h1>
          <p className="mt-1 text-sm text-gray-500">管理训练数据集和训练配置</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={exportSamples}>
            <Download className="w-4 h-4 mr-1" />导出数据
          </Button>
        </div>
      </div>

      {trainResult && (
        <div className={`p-3 rounded-lg text-sm ${trainResult.success ? 'bg-green-50 text-green-700' : 'bg-red-50 text-red-700'}`}>
          {trainResult.message}
        </div>
      )}

      {/* 当前模型 + 训练数据 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* 当前模型 */}
        <div className="bg-white border rounded-lg">
          <div className="px-4 py-3 border-b bg-gray-50">
            <h3 className="font-medium text-sm">当前模型</h3>
          </div>
          <div className="p-4 space-y-3 text-sm">
            <div className="flex justify-between">
              <span className="text-gray-500">版本</span>
              <span className="font-mono">{status?.model_version || '-'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-gray-500">训练时间</span>
              <span className="font-mono text-xs">{status?.last_trained_at ? new Date(status.last_trained_at).toLocaleString() : '-'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-gray-500">训练样本</span>
              <span className="font-mono">{status?.training_samples?.toLocaleString() || '0'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-gray-500">特征数</span>
              <span className="font-mono">{status?.feature_count || '35'}</span>
            </div>
            <div className="pt-2 border-t">
              <Button size="sm" variant="outline" className="w-full"
                onClick={() => { loadTrainingCharts(); setChartModalOpen(true); if (selectedChart) loadChartImage(selectedChart); }}
                disabled={!status?.model_version}>
                查看训练图表
              </Button>
            </div>
          </div>
        </div>

        {/* 训练数据 */}
        <div className="bg-white border rounded-lg lg:col-span-2">
          <div className="px-4 py-3 border-b bg-gray-50 flex items-center justify-between">
            <h3 className="font-medium text-sm">训练数据</h3>
            <div className="flex gap-2">
              <Button size="sm" onClick={() => triggerTraining(true)} disabled={training}>
                {training ? '训练中...' : '训练模型'}
              </Button>
            </div>
          </div>
          <div className="p-4">
            {trainingStats ? (
              <div className="grid grid-cols-2 gap-6">
                {/* 左侧：样本统计 */}
                <div>
                  <div className="text-xs text-gray-500 uppercase tracking-wide mb-3">样本统计</div>
                  <div className="space-y-2">
                    <div className="flex justify-between text-sm">
                      <span>总样本</span>
                      <span className="font-mono font-medium">{trainingStats.total.toLocaleString()}</span>
                    </div>
                    <div className="flex justify-between text-sm">
                      <span className="flex items-center gap-2">
                        <span className="w-2 h-2 bg-red-500 rounded-full"></span>攻击样本
                      </span>
                      <span className="font-mono">{trainingStats.attack_samples.toLocaleString()}</span>
                    </div>
                    <div className="flex justify-between text-sm">
                      <span className="flex items-center gap-2">
                        <span className="w-2 h-2 bg-green-500 rounded-full"></span>正常样本
                      </span>
                      <span className="font-mono">{trainingStats.normal_samples.toLocaleString()}</span>
                    </div>
                    <div className="flex justify-between text-sm pt-2 border-t">
                      <span className="flex items-center gap-2">
                        <span className="w-2 h-2 bg-blue-500 rounded-full"></span>高质量样本
                      </span>
                      <span className="font-mono font-medium text-blue-600">{trainingStats.high_quality_samples}</span>
                    </div>
                  </div>
                  {trainingStats.total > 0 && (
                    <div className="mt-4">
                      <div className="h-2 bg-gray-100 rounded-full overflow-hidden flex">
                        <div className="bg-red-500 h-full" style={{ width: `${(trainingStats.attack_samples / trainingStats.total) * 100}%` }} />
                        <div className="bg-green-500 h-full" style={{ width: `${(trainingStats.normal_samples / trainingStats.total) * 100}%` }} />
                      </div>
                      <div className="flex justify-between text-xs text-gray-400 mt-1">
                        <span>攻击 {((trainingStats.attack_samples / trainingStats.total) * 100).toFixed(1)}%</span>
                        <span>正常 {((trainingStats.normal_samples / trainingStats.total) * 100).toFixed(1)}%</span>
                      </div>
                    </div>
                  )}
                </div>
                {/* 右侧：数据来源 */}
                <div>
                  <div className="text-xs text-gray-500 uppercase tracking-wide mb-3">数据来源</div>
                  <div className="space-y-2 text-sm">
                    {trainingStats.sources && Object.entries(trainingStats.sources).map(([key, value]) => (
                      <div key={key} className="flex justify-between">
                        <span className="text-gray-600">{getSourceTypeName(key)}</span>
                        <span className="font-mono">{value}</span>
                      </div>
                    ))}
                    {(!trainingStats.sources || Object.keys(trainingStats.sources).length === 0) && (
                      <div className="text-gray-400 text-xs">暂无数据来源</div>
                    )}
                  </div>
                  <div className="mt-3 pt-3 border-t text-xs text-gray-400">
                    训练数据来自下方的训练样本列表，包括攻击日志、AI研判、人工标注、POW验证等来源
                  </div>
                </div>
              </div>
            ) : (
              <div className="text-center py-8 text-gray-500 text-sm">暂无数据</div>
            )}
          </div>
        </div>
      </div>

      {/* 训练配置 */}
      {config && (
        <div className="bg-white border rounded-lg">
          <div className="px-4 py-3 border-b bg-gray-50 flex items-center justify-between">
            <h3 className="font-medium text-sm">训练配置</h3>
            <Button size="sm" onClick={saveConfig} disabled={saving}>{saving ? '保存中...' : '保存'}</Button>
          </div>
          <div className="p-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="flex items-center justify-between">
                <span className="text-sm">自动训练</span>
                <button
                  onClick={() => setConfig({ ...config, auto_train_enabled: !config.auto_train_enabled })}
                  className={`relative inline-flex h-5 w-9 items-center rounded-full ${config.auto_train_enabled ? 'bg-blue-600' : 'bg-gray-300'}`}>
                  <span className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${config.auto_train_enabled ? 'translate-x-4' : 'translate-x-0.5'}`} />
                </button>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-sm whitespace-nowrap">训练间隔</span>
                <Input type="number" value={config.train_interval_hours}
                  onChange={(e) => setConfig({ ...config, train_interval_hours: parseInt(e.target.value) || 24 })}
                  className="h-8 w-20" />
                <span className="text-xs text-gray-500">小时</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-sm whitespace-nowrap">最小样本数</span>
                <Input type="number" value={config.min_samples_for_train}
                  onChange={(e) => setConfig({ ...config, min_samples_for_train: parseInt(e.target.value) || 1000 })}
                  className="h-8 w-24" />
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 样本列表 */}
      <div className="bg-white border rounded-lg">
        <div className="px-4 py-3 border-b bg-gray-50 flex items-center justify-between">
          <h3 className="font-medium text-sm">训练样本</h3>
          <div className="flex items-center gap-2">
            {selectedIds.size > 0 && (
              <Button variant="destructive" size="sm" onClick={batchDelete} disabled={batchLoading}>
                删除选中 ({selectedIds.size})
              </Button>
            )}
            <Button variant="outline" size="sm" onClick={() => clearSamples('used')}>清除已训练</Button>
            <Button variant="outline" size="sm" onClick={() => clearSamples('low_quality')}>清除低质量</Button>
            <Button variant="ghost" size="sm" onClick={() => { loadSamples(); loadTrainingStats(); }}>
              <RefreshCw className="w-4 h-4" />
            </Button>
          </div>
        </div>
        {/* 筛选栏 */}
        <div className="p-3 border-b bg-gray-50/50 flex flex-wrap gap-2">
          <select value={filterLabel} onChange={(e) => { setFilterLabel(e.target.value); setPage(1); }} className="h-8 px-2 text-sm border rounded">
            <option value="">全部标签</option>
            <option value="attack">攻击</option>
            <option value="normal">正常</option>
          </select>
          <select value={filterSourceType} onChange={(e) => { setFilterSourceType(e.target.value); setPage(1); }} className="h-8 px-2 text-sm border rounded">
            <option value="">全部来源</option>
            <option value="attack_log">攻击日志</option>
            <option value="traffic_log">流量日志</option>
            <option value="ml_detection">ML检测</option>
            <option value="ai_review">AI研判</option>
            <option value="human_label">人工标注</option>
            <option value="pow_verified">POW验证</option>
          </select>
          <select value={filterHighQuality} onChange={(e) => { setFilterHighQuality(e.target.value); setPage(1); }} className="h-8 px-2 text-sm border rounded">
            <option value="">全部质量</option>
            <option value="true">高质量</option>
          </select>
          <select value={filterUsed} onChange={(e) => { setFilterUsed(e.target.value); setPage(1); }} className="h-8 px-2 text-sm border rounded">
            <option value="">全部状态</option>
            <option value="true">已训练</option>
            <option value="false">未训练</option>
          </select>
        </div>
        {/* 表格 */}
        <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
          <table className="w-full text-xs">
            <thead className="bg-gray-50 border-b border-gray-200 sticky top-0 z-10">
              <tr>
                <th className="px-2 py-2 text-left">
                  <input type="checkbox" checked={selectedIds.size === samples.length && samples.length > 0}
                    onChange={toggleSelectAll} className="rounded w-3.5 h-3.5" />
                </th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">时间</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">Ray ID</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">来源IP</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">请求</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">标签</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">来源</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">标注</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">质量</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">状态</th>
                <th className="px-2 py-2 text-left font-medium text-gray-600">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-100">
              {samples.map((sample) => (
                <tr key={sample.id} className={`hover:bg-gray-50 transition-colors ${selectedIds.has(sample.id) ? 'bg-blue-50' : ''}`}>
                  <td className="px-2 py-1.5">
                    <input type="checkbox" checked={selectedIds.has(sample.id)} onChange={() => toggleSelect(sample.id)} className="rounded w-3.5 h-3.5" />
                  </td>
                  <td className="px-2 py-1.5 whitespace-nowrap text-gray-600">
                    {new Date(sample.created_at).toLocaleString()}
                  </td>
                  <td className="px-2 py-1.5 whitespace-nowrap">
                    <span className="font-mono text-gray-500" title={sample.ray_id || ''}>{sample.ray_id ? sample.ray_id.slice(0, 8) + '...' : '-'}</span>
                  </td>
                  <td className="px-2 py-1.5 whitespace-nowrap">
                    <div className="flex items-center gap-1">
                      {sample.source_country && sample.source_country !== 'Unknown' && (
                        <span className="text-base" title={getCountryName(sample.source_country)}>{getCountryFlag(sample.source_country)}</span>
                      )}
                      <span className="font-mono text-gray-900">{sample.source_ip || '-'}</span>
                    </div>
                  </td>
                  <td className="px-2 py-1.5 text-gray-700 max-w-[200px]">
                    <div className="font-medium truncate">{sample.method} {sample.path}</div>
                    {sample.query_string && <div className="text-gray-400 truncate">?{sample.query_string}</div>}
                  </td>
                  <td className="px-2 py-1.5 whitespace-nowrap">{getLabelBadge(sample.label)}</td>
                  <td className="px-2 py-1.5 whitespace-nowrap">
                    <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-gray-100 text-gray-600">{getSourceTypeName(sample.source_type)}</span>
                  </td>
                  <td className="px-2 py-1.5 whitespace-nowrap text-gray-500">{getLabelSourceName(sample.label_source)}</td>
                  <td className="px-2 py-1.5 whitespace-nowrap">
                    {sample.is_high_quality ? (
                      <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-blue-100 text-blue-700">高质量</span>
                    ) : (
                      <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-gray-100 text-gray-500">普通</span>
                    )}
                  </td>
                  <td className="px-2 py-1.5 whitespace-nowrap">
                    {sample.used_in_training ? (
                      <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-green-100 text-green-700">已训练</span>
                    ) : (
                      <span className="inline-block px-1.5 py-0.5 rounded text-xs font-medium bg-yellow-100 text-yellow-700">待训练</span>
                    )}
                  </td>
                  <td className="px-2 py-1.5">
                    <button onClick={() => deleteSample(sample.id)} className="p-1 text-gray-400 hover:text-red-500" title="删除">
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
              {samples.length === 0 && (
                <tr><td colSpan={11} className="px-2 py-8 text-center text-gray-400">暂无训练样本，数据会自动从攻击日志、AI研判、人工标注、POW验证同步</td></tr>
              )}
            </tbody>
          </table>
        </div>
        {/* 分页 */}
        {totalPages > 1 && (
          <div className="flex items-center justify-between px-4 py-3 border-t">
            <div className="text-sm text-gray-500">共 {total} 条，第 {page}/{totalPages} 页</div>
            <div className="flex items-center gap-1">
              <Button variant="outline" size="sm" onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}>
                <ChevronLeft className="w-4 h-4" />
              </Button>
              <Button variant="outline" size="sm" onClick={() => setPage(p => Math.min(totalPages, p + 1))} disabled={page === totalPages}>
                <ChevronRight className="w-4 h-4" />
              </Button>
            </div>
          </div>
        )}
      </div>

      {/* 训练图表弹窗 */}
      {chartModalOpen && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50" onClick={() => setChartModalOpen(false)}>
          <div className="bg-white rounded-lg w-full max-w-4xl max-h-[85vh] overflow-hidden m-4" onClick={(e) => e.stopPropagation()}>
            <div className="sticky top-0 bg-white border-b px-5 py-4 flex items-center justify-between">
              <div>
                <h3 className="font-medium">模型训练可视化</h3>
                <p className="text-sm text-gray-500 mt-0.5">训练完成后自动生成分析图表</p>
              </div>
              <button onClick={() => setChartModalOpen(false)} className="text-gray-400 hover:text-gray-600 text-xl">✕</button>
            </div>
            <div className="p-5 overflow-y-auto max-h-[calc(85vh-80px)]">
              {chartsLoading ? (
                <div className="text-center py-12 text-gray-500 text-sm">加载中...</div>
              ) : trainingCharts.length > 0 ? (
                <div className="space-y-4">
                  {/* 图表选择按钮 */}
                  <div className="flex flex-wrap gap-2">
                    {trainingCharts.map((chart) => (
                      <button key={chart.name} onClick={() => chart.available && handleSelectChart(chart.name)}
                        disabled={!chart.available}
                        className={`px-3 py-2 text-sm rounded-lg border transition-all ${
                          selectedChart === chart.name ? 'bg-blue-50 border-blue-300 text-blue-700'
                            : chart.available ? 'bg-white hover:bg-gray-50 border-gray-200 text-gray-700'
                            : 'bg-gray-100 border-gray-200 text-gray-400 cursor-not-allowed'
                        }`}>
                        {chart.description}
                        {!chart.available && <span className="ml-1 text-xs">(未生成)</span>}
                      </button>
                    ))}
                  </div>
                  {/* 图表显示区域 */}
                  {selectedChart ? (
                    <div className="border rounded-lg p-4 bg-gray-50 min-h-[300px] flex items-center justify-center">
                      {chartImageLoading ? (
                        <div className="text-gray-500 text-sm">加载图表中...</div>
                      ) : chartImageUrl ? (
                        <img src={chartImageUrl}
                          alt={trainingCharts.find(c => c.name === selectedChart)?.description || selectedChart}
                          className="max-w-full max-h-[500px] mx-auto rounded shadow-sm object-contain" />
                      ) : chartError ? (
                        <div className="text-center">
                          <div className="text-red-500 text-sm mb-2">{chartError}</div>
                          <button onClick={() => loadChartImage(selectedChart)} className="text-blue-600 text-sm hover:underline">重试</button>
                        </div>
                      ) : (
                        <div className="text-gray-500 text-sm">图表加载失败</div>
                      )}
                    </div>
                  ) : (
                    <div className="text-center py-16 text-gray-500 text-sm border rounded-lg bg-gray-50">
                      尚无可用图表，请先训练模型
                    </div>
                  )}
                </div>
              ) : (
                <div className="text-center py-16 text-gray-500 text-sm">暂无可视化图表，请先训练模型后查看</div>
              )}
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
