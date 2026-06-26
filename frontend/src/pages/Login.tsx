import { useState, FormEvent } from 'react';
import { Shield, Loader2, User, Lock, KeyRound, ArrowLeft, Sparkles } from 'lucide-react';
import api from '../api';
import Logo from '../components/Logo';

interface LoginProps {
  onLogin: () => void;
}

interface LoginResponse {
  token?: string;
  require_2fa?: boolean;
  temp_token?: string;
  user?: {
    username: string;
    two_fa_enabled: boolean;
  };
}

interface Verify2FAResponse {
  token: string;
  user?: {
    username: string;
    two_fa_enabled: boolean;
  };
}

export default function Login({ onLogin }: LoginProps) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [require2FA, setRequire2FA] = useState(false);
  const [tempToken, setTempToken] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      const response = await api.post<any, LoginResponse>('/auth/login', { username, password });
      
      if (response.require_2fa) {
        // 需要双因素认证
        setRequire2FA(true);
        setTempToken(response.temp_token || '');
      } else if (response.token) {
        // 登录成功，保存 token
        localStorage.setItem('token', response.token);
        // 调用 onLogin 更新认证状态，App.tsx 会自动处理跳转
        onLogin();
      } else {
        setError('登录响应异常');
      }
    } catch (err: any) {
      setError(err.response?.data?.error || '登录失败，请检查用户名或密码');
    } finally {
      setLoading(false);
    }
  };

  const handleVerify2FA = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      const response = await api.post<any, Verify2FAResponse>('/auth/verify-2fa', {
        username,
        code,
        token: tempToken,
      });
      
      localStorage.setItem('token', response.token);
      // 调用 onLogin 更新认证状态
      onLogin();
    } catch (err: any) {
      setError(err.response?.data?.error || '验证码错误');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0a0a0f] flex items-center justify-center p-4 relative overflow-hidden">
      {/* 动态背景 */}
      <div className="absolute inset-0">
        {/* 网格背景 */}
        <div 
          className="absolute inset-0 opacity-[0.02]"
          style={{
            backgroundImage: `linear-gradient(rgba(255,255,255,.5) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,.5) 1px, transparent 1px)`,
            backgroundSize: '60px 60px'
          }}
        />
        
        {/* 主光晕 - 蓝紫渐变 */}
        <div className="absolute top-0 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[800px] h-[600px] bg-gradient-to-br from-blue-600/30 via-violet-600/20 to-transparent blur-[100px] rounded-full animate-pulse" />
        
        {/* 右侧光晕 */}
        <div className="absolute top-1/2 right-0 translate-x-1/2 w-[400px] h-[400px] bg-gradient-to-l from-cyan-500/20 to-transparent blur-[80px] rounded-full" />
        
        {/* 左下光晕 */}
        <div className="absolute bottom-0 left-0 -translate-x-1/4 translate-y-1/4 w-[500px] h-[500px] bg-gradient-to-tr from-purple-600/15 to-transparent blur-[100px] rounded-full" />
        
        {/* 浮动粒子效果 */}
        <div className="absolute top-1/4 left-1/4 w-2 h-2 bg-blue-400/40 rounded-full animate-bounce" style={{ animationDelay: '0s', animationDuration: '3s' }} />
        <div className="absolute top-1/3 right-1/4 w-1.5 h-1.5 bg-violet-400/40 rounded-full animate-bounce" style={{ animationDelay: '1s', animationDuration: '4s' }} />
        <div className="absolute bottom-1/3 left-1/3 w-1 h-1 bg-cyan-400/40 rounded-full animate-bounce" style={{ animationDelay: '2s', animationDuration: '3.5s' }} />
      </div>

      {/* 主容器 */}
      <div className="relative z-10 w-full max-w-[420px]">
        {/* Logo 区域 */}
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center mb-4">
            <div className="relative">
              <div className="absolute inset-0 bg-gradient-to-r from-blue-500 to-violet-500 rounded-2xl blur-xl opacity-50 animate-pulse" />
              <div className="relative w-16 h-16 bg-gradient-to-br from-blue-500 via-violet-500 to-purple-600 rounded-2xl flex items-center justify-center shadow-2xl">
                <Logo className="w-8 h-8 text-white" aria-hidden="true" />
              </div>
            </div>
          </div>
          <h1 className="text-3xl font-bold bg-gradient-to-r from-white via-white to-zinc-400 bg-clip-text text-transparent">
            AegisWAF
          </h1>
          <p className="text-zinc-500 text-sm mt-2 flex items-center justify-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5" />
            下一代智能Web应用防火墙
          </p>
        </div>

        {/* 登录卡片 */}
        <div className="relative group">
          {/* 卡片边框光效 */}
          <div className="absolute -inset-[1px] bg-gradient-to-r from-blue-500/50 via-violet-500/50 to-purple-500/50 rounded-2xl opacity-0 group-hover:opacity-100 blur-sm transition-opacity duration-500" />
          
          <div className="relative bg-[#12121a]/90 backdrop-blur-2xl border border-white/[0.08] rounded-2xl p-8 shadow-2xl">
            {/* 卡片标题 */}
            <div className="text-center mb-6">
              <h2 className="text-white text-xl font-semibold">
                {require2FA ? '双因素认证' : '欢迎回来'}
              </h2>
              <p className="text-zinc-500 text-sm mt-1.5">
                {require2FA ? '请输入您的验证码以完成登录' : '登录到管理控制台'}
              </p>
            </div>

            {/* 错误提示 */}
            {error && (
              <div className="mb-5 p-3.5 bg-red-500/10 border border-red-500/20 rounded-xl text-red-400 text-sm flex items-center gap-2 animate-in slide-in-from-top-2 duration-300">
                <div className="w-1.5 h-1.5 bg-red-400 rounded-full animate-pulse" />
                {error}
              </div>
            )}

            {!require2FA ? (
              <form onSubmit={handleLogin} className="space-y-5">
                {/* 用户名输入 */}
                <div className="space-y-2">
                  <label className="block text-zinc-400 text-sm font-medium">用户名</label>
                  <div className="relative group/input">
                    <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none">
                      <User className="w-4 h-4 text-zinc-500 group-focus-within/input:text-blue-400 transition-colors" />
                    </div>
                    <input
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      className="w-full h-12 pl-10 pr-4 bg-white/[0.03] border border-white/[0.08] rounded-xl text-white placeholder-zinc-600 text-sm focus:outline-none focus:border-blue-500/50 focus:bg-white/[0.05] focus:ring-2 focus:ring-blue-500/20 transition-all duration-300"
                      placeholder="请输入用户名"
                      required
                      autoFocus
                    />
                  </div>
                </div>

                {/* 密码输入 */}
                <div className="space-y-2">
                  <label className="block text-zinc-400 text-sm font-medium">密码</label>
                  <div className="relative group/input">
                    <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none">
                      <Lock className="w-4 h-4 text-zinc-500 group-focus-within/input:text-blue-400 transition-colors" />
                    </div>
                    <input
                      type="password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full h-12 pl-10 pr-4 bg-white/[0.03] border border-white/[0.08] rounded-xl text-white placeholder-zinc-600 text-sm focus:outline-none focus:border-blue-500/50 focus:bg-white/[0.05] focus:ring-2 focus:ring-blue-500/20 transition-all duration-300"
                      placeholder="请输入密码"
                      required
                    />
                  </div>
                </div>

                {/* 登录按钮 */}
                <button
                  type="submit"
                  disabled={loading}
                  className="relative w-full h-12 mt-2 overflow-hidden rounded-xl font-medium text-sm transition-all duration-300 disabled:opacity-50 disabled:cursor-not-allowed group/btn"
                >
                  <div className="absolute inset-0 bg-gradient-to-r from-blue-500 via-violet-500 to-purple-500 transition-all duration-300 group-hover/btn:scale-105" />
                  <div className="absolute inset-0 bg-gradient-to-r from-blue-600 via-violet-600 to-purple-600 opacity-0 group-hover/btn:opacity-100 transition-opacity duration-300" />
                  <span className="relative flex items-center justify-center gap-2 text-white">
                    {loading && <Loader2 className="w-4 h-4 animate-spin" />}
                    {loading ? '正在登录...' : '登录'}
                  </span>
                </button>
              </form>
            ) : (
              <form onSubmit={handleVerify2FA} className="space-y-5">
                {/* 验证码输入 */}
                <div className="space-y-2">
                  <label className="block text-zinc-400 text-sm font-medium">验证码</label>
                  <div className="relative group/input">
                    <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none">
                      <KeyRound className="w-4 h-4 text-zinc-500 group-focus-within/input:text-blue-400 transition-colors" />
                    </div>
                    <input
                      type="text"
                      value={code}
                      onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
                      className="w-full h-14 pl-10 pr-4 bg-white/[0.03] border border-white/[0.08] rounded-xl text-white text-center text-2xl tracking-[0.4em] font-mono placeholder-zinc-600 focus:outline-none focus:border-blue-500/50 focus:bg-white/[0.05] focus:ring-2 focus:ring-blue-500/20 transition-all duration-300"
                      placeholder="000000"
                      maxLength={6}
                      required
                      autoFocus
                    />
                  </div>
                  <p className="text-zinc-600 text-xs text-center mt-2">
                    请输入身份验证器应用中的 6 位数字代码
                  </p>
                </div>

                {/* 验证按钮 */}
                <button
                  type="submit"
                  disabled={loading}
                  className="relative w-full h-12 overflow-hidden rounded-xl font-medium text-sm transition-all duration-300 disabled:opacity-50 disabled:cursor-not-allowed group/btn"
                >
                  <div className="absolute inset-0 bg-gradient-to-r from-blue-500 via-violet-500 to-purple-500 transition-all duration-300 group-hover/btn:scale-105" />
                  <div className="absolute inset-0 bg-gradient-to-r from-blue-600 via-violet-600 to-purple-600 opacity-0 group-hover/btn:opacity-100 transition-opacity duration-300" />
                  <span className="relative flex items-center justify-center gap-2 text-white">
                    {loading && <Loader2 className="w-4 h-4 animate-spin" />}
                    {loading ? '正在验证...' : '验证并登录'}
                  </span>
                </button>

                {/* 返回按钮 */}
                <button
                  type="button"
                  onClick={() => {
                    setRequire2FA(false);
                    setTempToken('');
                    setError('');
                  }}
                  className="w-full h-10 flex items-center justify-center gap-2 text-zinc-500 hover:text-white text-sm transition-colors duration-300"
                >
                  <ArrowLeft className="w-4 h-4" />
                  返回登录
                </button>
              </form>
            )}
          </div>
        </div>

        {/* 底部信息 */}
        <div className="mt-6 text-center">
          <p className="text-zinc-600 text-xs">
            受保护的安全访问 · 所有操作均有记录
          </p>
        </div>
      </div>
    </div>
  );
}
