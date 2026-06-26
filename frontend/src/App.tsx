import { BrowserRouter as Router, Routes, Route, Navigate, useNavigate } from 'react-router-dom';
import { useState, useEffect } from 'react';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import Sites from './pages/Sites';
import SSLCertificates from './pages/SSLCertificates';
import IPRestrictions from './pages/IPRestrictions';
import BlockedIPs from './pages/BlockedIPs';
import AttackLogs from './pages/AttackLogs';
import TrafficReview from './pages/TrafficReview';
import Patterns from './pages/Patterns';
import WhitelistRules from './pages/WhitelistRules';
import AIConfig from './pages/AIConfig';
import AISettings from './pages/AISettings';
import AttackerProfiles from './pages/AttackerProfiles';
import MLWAF from './pages/MLWAF';
import MLTraining from './pages/MLTraining';
import MLEvaluation from './pages/MLEvaluation';
import HumanTrust from './pages/HumanTrust';
import Settings from './pages/Settings';
import Layout from './components/Layout';
import Loading from './components/Loading';
import { DialogProvider } from './components/ui/dialogProvider';
import { ToastProvider } from './components/ui/toast';

function AppRoutes() {
  const navigate = useNavigate();
  const [isAuthenticated, setIsAuthenticated] = useState<boolean>(() => {
    return !!localStorage.getItem('token');
  });
  const [loading, setLoading] = useState<boolean>(true);

  useEffect(() => {
    const token = localStorage.getItem('token');
    setIsAuthenticated(!!token);
    setLoading(false);
  }, []);

  const handleLogin = () => {
    setIsAuthenticated(true);
    // 登录成功后立即跳转到首页
    navigate('/', { replace: true });
  };

  const handleLogout = () => {
    localStorage.removeItem('token');
    setIsAuthenticated(false);
    navigate('/login', { replace: true });
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-screen bg-black">
        <Loading text="加载中" size="lg" className="text-white" />
      </div>
    );
  }

  return (
    <Routes>
      <Route 
        path="/login" 
        element={
          isAuthenticated ? (
            <Navigate to="/" replace />
          ) : (
            <Login onLogin={handleLogin} />
          )
        } 
      />
      <Route
        path="/*"
        element={
          isAuthenticated ? (
            <Layout onLogout={handleLogout}>
              <Routes>
                <Route path="/" element={<Dashboard />} />
                <Route path="/sites" element={<Sites />} />
                <Route path="/ssl-certificates" element={<SSLCertificates />} />
                <Route path="/ip-restrictions" element={<IPRestrictions />} />
                <Route path="/blocked-ips" element={<BlockedIPs />} />
                <Route path="/logs" element={<AttackLogs />} />
                <Route path="/traffic" element={<TrafficReview />} />
                <Route path="/patterns" element={<Patterns />} />
                <Route path="/whitelist" element={<WhitelistRules />} />
                <Route path="/ai" element={<AIConfig />} />
                <Route path="/ai/settings" element={<AISettings />} />
                <Route path="/ai/attacker-profiles" element={<AttackerProfiles />} />
                <Route path="/ai/ml-waf" element={<MLWAF />} />
                <Route path="/ai/ml-waf/logs" element={<MLWAF />} />
                <Route path="/ai/ml-training" element={<MLTraining />} />
                <Route path="/ai/ml-evaluation" element={<MLEvaluation />} />
                <Route path="/ai/human-trust" element={<HumanTrust />} />
                <Route path="/settings" element={<Settings />} />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </Layout>
          ) : (
            <Navigate to="/login" replace />
          )
        }
      />
    </Routes>
  );
}

function App() {
  return (
    <Router>
      <DialogProvider>
        <ToastProvider>
          <AppRoutes />
        </ToastProvider>
      </DialogProvider>
    </Router>
  );
}

export default App;
