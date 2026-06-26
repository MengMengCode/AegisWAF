import { useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';
import api from '../api';
import Loading from '../components/Loading';
import { MLWAFConfig as ConfigType, HealthStatus, DEFAULT_CONFIG } from './mlwaf-types';
import MLWAFConfigComponent from './MLWAFConfig';
import MLWAFLogs from './MLWAFLogs';

export default function MLWAF() {
  const location = useLocation();
  
  // 根据 URL 路径确定 activeTab
  const getTabFromPath = (): 'config' | 'logs' => {
    if (location.pathname === '/ai/ml-waf/logs') return 'logs';
    return 'config';
  };

  const [loading, setLoading] = useState(true);
  const [config, setConfig] = useState<ConfigType | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const activeTab = getTabFromPath();

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    setLoading(true);
    try {
      try {
        const healthRes = await api.get('/ai/ml-waf/health');
        setHealth(healthRes.data || healthRes);
      } catch {
        setHealth({ status: 'unhealthy', error: 'ML服务未启动' });
      }

      try {
        const configRes = await api.get('/ai/ml-waf/db-config');
        setConfig(configRes.data || configRes);
      } catch {
        setConfig(DEFAULT_CONFIG);
      }
    } finally {
      setLoading(false);
    }
  };

  if (loading) return <Loading />;

  const isHealthy = health?.status === 'ok';

  // 根据 activeTab 显示不同的页面标题
  const pageTitle = activeTab === 'config' ? 'ML-WAF 配置' : '检测日志';
  const pageDesc = activeTab === 'config' 
    ? '配置 ML-WAF 参数' 
    : '查看 ML 引擎的检测日志和决策记录';

  return (
    <div className="space-y-6 animate-fade-in">
      {/* 页面标题 */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">{pageTitle}</h1>
          <p className="mt-1 text-sm text-gray-500">{pageDesc}</p>
        </div>
        <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${
          isHealthy ? 'bg-green-100 text-green-800' : 'bg-red-100 text-red-800'
        }`}>
          {isHealthy ? 'ML服务正常' : 'ML服务异常'}
        </span>
      </div>

      {/* 配置标签页 */}
      {activeTab === 'config' && config && (
        <MLWAFConfigComponent 
          config={config} 
          setConfig={setConfig} 
        />
      )}

      {/* 检测日志标签页 */}
      {activeTab === 'logs' && <MLWAFLogs />}
    </div>
  );
}
