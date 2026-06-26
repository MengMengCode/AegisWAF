import { useState } from 'react';
import { Shield, ArrowRight, Lock, User } from 'lucide-react';
import api from '../api';

export default function Login({ onLogin }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [require2FA, setRequire2FA] = useState(false);
  const [tempToken, setTempToken] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleLogin = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      const response = await api.post('/auth/login', { username, password });
      
      if (response.require_2fa) {
        setRequire2FA(true);
        setTempToken(response.temp_token);
      } else {
        localStorage.setItem('token', response.token);
        onLogin();
      }
    } catch (err) {
      setError(err.response?.data?.error || '登录失败，请检查用户名或密码');
    } finally {
      setLoading(false);
    }
  };

  const handleVerify2FA = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      const response = await api.post('/auth/verify-2fa', {
        username,
        code,
        token: tempToken,
      });
      
      localStorage.setItem('token', response.token);
      onLogin();
    } catch (err) {
      setError(err.response?.data?.error || '验证码错误');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#fafafa] relative overflow-hidden">
      {/* 背景装饰 */}
      <div className="absolute inset-0 z-0">
        <div className="absolute inset-0 bg-[linear-gradient(to_right,#80808012_1px,transparent_1px),linear-gradient(to_bottom,#80808012_1px,transparent_1px)] bg-[size:24px_24px]"></div>
        <div className="absolute left-0 right-0 top-0 -z-10 m-auto h-[310px] w-[310px] rounded-full bg-purple-500 opacity-20 blur-[100px]"></div>
      </div>

      <div className="w-full max-w-[400px] mx-4 z-10">
        <div className="bg-white rounded-2xl shadow-[0_8px_30px_rgb(0,0,0,0.04)] border border-gray-100 p-8 md:p-10">
          {/* Logo区域 */}
          <div className="flex flex-col items-center mb-8">
            <div className="w-12 h-12 bg-white rounded-xl flex items-center justify-center text-gray-900 mb-4 shadow-lg shadow-gray-200/60">
              <svg
                viewBox="0 0 1024 1024"
                version="1.1"
                xmlns="http://www.w3.org/2000/svg"
                aria-hidden="true"
                className="w-8 h-8 text-black"
              >
                <path
                  d="M512 0l438.857143 256v512L512 1024l-438.857143-256v-512L512 0z m0 89.526857L146.285714 302.884571v418.157715l365.714286 213.284571 365.714286-213.357714V302.957714L512 89.526857z m237.860571 244.443429l36.278858 63.488L548.571429 533.211429V804.571429h-73.142858V533.138286L237.860571 397.458286l36.278858-63.488L512 469.796571l237.860571-135.826285z"
                  fill="currentColor"
                />
              </svg>
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-gray-900">AegisWAF</h1>
            <p className="text-sm text-gray-500 mt-2">下一代智能Web应用防火墙</p>
          </div>

          {error && (
            <div className="mb-6 p-3 bg-red-50 border border-red-100 rounded-lg flex items-center gap-2 text-red-600 text-sm animate-in fade-in slide-in-from-top-2">
              <div className="w-1 h-1 rounded-full bg-red-500"></div>
              {error}
            </div>
          )}

          {!require2FA ? (
            <form onSubmit={handleLogin} className="space-y-5">
              <div className="space-y-1.5">
                <label className="block text-xs font-semibold text-gray-500 uppercase tracking-wider ml-1">用户名</label>
                <div className="relative group">
                  <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-gray-400 group-focus-within:text-black transition-colors">
                    <User className="w-5 h-5" />
                  </div>
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="block w-full pl-10 pr-3 py-2.5 bg-gray-50 border border-gray-200 rounded-lg text-gray-900 placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-black/5 focus:border-black transition-all sm:text-sm"
                    placeholder="请输入管理员账号"
                    required
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-semibold text-gray-500 uppercase tracking-wider ml-1">密码</label>
                <div className="relative group">
                  <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-gray-400 group-focus-within:text-black transition-colors">
                    <Lock className="w-5 h-5" />
                  </div>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="block w-full pl-10 pr-3 py-2.5 bg-gray-50 border border-gray-200 rounded-lg text-gray-900 placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-black/5 focus:border-black transition-all sm:text-sm"
                    placeholder="请输入密码"
                    required
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full flex items-center justify-center gap-2 bg-black hover:bg-gray-800 text-white font-medium py-2.5 px-4 rounded-lg transition-all duration-200 disabled:opacity-70 disabled:cursor-not-allowed shadow-lg shadow-black/10 mt-2"
              >
                {loading ? (
                  <div className="w-5 h-5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                ) : (
                  <>
                    登录系统 <ArrowRight className="w-4 h-4" />
                  </>
                )}
              </button>
            </form>
          ) : (
            <form onSubmit={handleVerify2FA} className="space-y-6 animate-in fade-in slide-in-from-right-4">
              <div className="text-center">
                <h3 className="text-lg font-medium text-gray-900">两步验证</h3>
                <p className="text-sm text-gray-500 mt-1">请输入您的 Authenticator 验证码</p>
              </div>

              <div className="space-y-1.5">
                <div className="relative">
                  <input
                    type="text"
                    value={code}
                    onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    className="block w-full text-center tracking-[0.5em] text-2xl font-mono py-3 bg-gray-50 border border-gray-200 rounded-lg text-gray-900 focus:outline-none focus:ring-2 focus:ring-black/5 focus:border-black transition-all"
                    placeholder="000000"
                    autoFocus
                    required
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full flex items-center justify-center gap-2 bg-black hover:bg-gray-800 text-white font-medium py-2.5 px-4 rounded-lg transition-all duration-200 disabled:opacity-70 disabled:cursor-not-allowed shadow-lg shadow-black/10"
              >
                {loading ? (
                  <div className="w-5 h-5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                ) : (
                  '验证并登录'
                )}
              </button>
              
              <button
                type="button"
                onClick={() => {
                  setRequire2FA(false);
                  setCode('');
                  setError('');
                }}
                className="w-full text-sm text-gray-500 hover:text-gray-900 transition-colors"
              >
                返回账号登录
              </button>
            </form>
          )}
        </div>
        
        <div className="mt-8 text-center">
          <p className="text-xs text-gray-400">
            &copy; 2026 AegisWAF Security. All rights reserved.
          </p>
        </div>
      </div>
    </div>
  );
}
