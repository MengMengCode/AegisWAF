import { useEffect, useRef, useState } from 'react';
import api from '../api';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import Loading from '../components/Loading';
import { useDialog } from '../components/ui/dialogProvider';

interface AIConfigData {
  enabled: boolean;
  api_endpoint: string;
  api_key: string;
  api_key_set?: boolean;
  model: string;
  security_threshold: number;
  auto_block: boolean;
  auto_add_pattern: boolean;
  preset_prompts: string;
}

interface AttackerProfileConfigData {
  enabled: boolean;
  api_endpoint: string;
  api_key: string;
  api_key_set?: boolean;
  model: string;
  preset_prompts: string;
}

const clamp01 = (n: number) => Math.min(1, Math.max(0, n));

export default function AISettings() {
  const dialog = useDialog();
  const [loading, setLoading] = useState(true);
  const [apiEndpoint, setApiEndpoint] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [model, setModel] = useState('');
  const [modelOptions, setModelOptions] = useState<string[]>([]);
  const [modelLoading, setModelLoading] = useState(false);
  const lastModelFetchKeyRef = useRef<string>('');
  const [apiSaving, setApiSaving] = useState(false);
  const [config, setConfig] = useState<AIConfigData | null>(null);
  const [threshold, setThreshold] = useState(0.7);
  const [prompts, setPrompts] = useState('');
  const [autoBlock, setAutoBlock] = useState(true);
  const [autoAddPattern, setAutoAddPattern] = useState(true);
  const [enabled, setEnabled] = useState(true);
  const [thresholdSaving, setThresholdSaving] = useState(false);
  const [promptsSaving, setPromptsSaving] = useState(false);
  const [toggleSaving, setToggleSaving] = useState(false);
  const [profileConfig, setProfileConfig] = useState<AttackerProfileConfigData | null>(null);
  const [profilePrompts, setProfilePrompts] = useState('');
  const [profilePromptsSaving, setProfilePromptsSaving] = useState(false);

  useEffect(() => { loadAllConfigs(); }, []);

  const loadAllConfigs = async () => {
    try {
      const [aiRes, profileRes] = await Promise.all([
        api.get<any, AIConfigData>('/ai/config'),
        api.get<any, AttackerProfileConfigData>('/attacker-profiles/config'),
      ]);
      setApiEndpoint(aiRes.api_endpoint || '');
      setApiKey(aiRes.api_key || '');
      setModel(aiRes.model || '');
      if (aiRes.model) setModelOptions([aiRes.model]);
      setConfig(aiRes);
      setThreshold(aiRes.security_threshold || 0.7);
      setPrompts(aiRes.preset_prompts || '');
      setAutoBlock(aiRes.auto_block ?? true);
      setAutoAddPattern(aiRes.auto_add_pattern ?? true);
      setEnabled(aiRes.enabled ?? true);
      setProfileConfig(profileRes);
      setProfilePrompts(profileRes.preset_prompts || '');
    } catch (error) {
      console.error('加载配置失败:', error);
    } finally {
      setLoading(false);
    }
  };

  const refreshModels = async (force: boolean) => {
    const ep = apiEndpoint.trim(), key = apiKey.trim();
    if (!ep) { if (force) await dialog.alert({ title: '提示', message: '请先填写 API 端点' }); return; }
    if (!key && !config?.api_key_set) { if (force) await dialog.alert({ title: '提示', message: '请先填写 API 密钥' }); return; }
    const fetchKey = `${ep}::${key}`;
    if (!force && lastModelFetchKeyRef.current === fetchKey) return;
    lastModelFetchKeyRef.current = fetchKey;
    setModelLoading(true);
    try {
      const res = await api.post<any, { models: string[] }>('/ai/models', { api_endpoint: ep, api_key: key });
      const models = Array.isArray(res?.models) ? res.models.filter((m: string) => typeof m === 'string' && m.trim()) : [];
      setModelOptions(models);
      if (models.length > 0 && (!model.trim() || !models.includes(model))) setModel(models[0]);
    } catch (e: any) {
      await dialog.alert({ title: '失败', message: e?.response?.data?.error || '刷新模型失败' });
    } finally { setModelLoading(false); }
  };

  const saveApiConfig = async () => {
    if (!config || !profileConfig) return;
    setApiSaving(true);
    try {
      await Promise.all([
        api.put('/ai/config', { ...config, api_endpoint: apiEndpoint, api_key: apiKey, model }),
        api.put('/attacker-profiles/config', { ...profileConfig, api_endpoint: apiEndpoint, api_key: apiKey, model }),
      ]);
      setConfig({ ...config, api_endpoint: apiEndpoint, api_key: apiKey, model });
      setProfileConfig({ ...profileConfig, api_endpoint: apiEndpoint, api_key: apiKey, model });
      await dialog.alert({ title: '成功', message: 'API配置保存成功' });
    } catch (e: any) {
      await dialog.alert({ title: '失败', message: e?.response?.data?.error || '保存失败' });
    } finally { setApiSaving(false); }
  };

  const saveThreshold = async () => {
    setThresholdSaving(true);
    try {
      const res = await api.patch('/ai/config', { security_threshold: threshold });
      setConfig(res.data || res);
      await dialog.alert({ title: '成功', message: '安全阈值保存成功' });
    } catch (e: any) {
      await dialog.alert({ title: '失败', message: e?.response?.data?.error || '保存失败' });
    } finally { setThresholdSaving(false); }
  };

  const savePrompts = async () => {
    setPromptsSaving(true);
    try {
      const res = await api.patch('/ai/config', { preset_prompts: prompts });
      setConfig(res.data || res);
      await dialog.alert({ title: '成功', message: '预设提示词保存成功' });
    } catch (e: any) {
      await dialog.alert({ title: '失败', message: e?.response?.data?.error || '保存失败' });
    } finally { setPromptsSaving(false); }
  };

  const saveAutomation = async (field: 'auto_block' | 'auto_add_pattern' | 'enabled', value: boolean) => {
    setToggleSaving(true);
    try {
      const res = await api.patch('/ai/config', { [field]: value });
      setConfig(res.data || res);
    } catch (e: any) {
      await dialog.alert({ title: '失败', message: e?.response?.data?.error || '保存失败' });
      if (field === 'auto_block') setAutoBlock(!value);
      if (field === 'auto_add_pattern') setAutoAddPattern(!value);
      if (field === 'enabled') setEnabled(!value);
    } finally { setToggleSaving(false); }
  };

  const saveProfilePrompts = async () => {
    if (!profileConfig) return;
    setProfilePromptsSaving(true);
    try {
      const res = await api.put('/attacker-profiles/config', { ...profileConfig, preset_prompts: profilePrompts });
      setProfileConfig(res.data || res);
      await dialog.alert({ title: '成功', message: '画像提示词保存成功' });
    } catch (e: any) {
      await dialog.alert({ title: '失败', message: e?.response?.data?.error || '保存失败' });
    } finally { setProfilePromptsSaving(false); }
  };

  const Toggle = ({ checked, disabled, onChange }: { checked: boolean; disabled?: boolean; onChange: (v: boolean) => void }) => (
    <label className="relative inline-flex items-center cursor-pointer">
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} className="sr-only peer" />
      <div className="w-9 h-5 bg-gray-200 rounded-full peer peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-black"></div>
    </label>
  );

  if (loading) return <Loading />;

  return (
    <div className="space-y-6 animate-fade-in">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-gray-900">AI设置</h1>
        <p className="text-gray-500 text-sm">配置AI研判和攻击者画像的模型参数</p>
      </div>

      <Card>
        <CardHeader className="py-3 px-4"><CardTitle className="text-sm">公共API配置</CardTitle></CardHeader>
        <CardContent className="space-y-3 px-4 pb-4">
          <div className="grid grid-cols-3 gap-3">
            <div>
              <label className="block mb-1 text-xs font-medium text-gray-600">API端点</label>
              <Input type="text" value={apiEndpoint} onChange={(e) => setApiEndpoint(e.target.value)} placeholder="https://api.openai.com/v1" className="h-9 text-sm" />
            </div>
            <div>
              <label className="block mb-1 text-xs font-medium text-gray-600">API密钥</label>
              <Input type="text" value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder="sk-..." className="h-9 text-sm" />
              {apiKey.includes('***') && <p className="text-xs text-amber-600 mt-1">脱敏密钥，更换请输入新密钥</p>}
            </div>
            <div>
              <label className="block mb-1 text-xs font-medium text-gray-600">模型</label>
              <div className="flex items-center gap-2">
                <select value={model} onChange={(e) => setModel(e.target.value)} className="h-9 flex-1 rounded-md border border-input bg-transparent px-3 text-sm">
                  {modelOptions.length > 0 ? modelOptions.map((m) => <option key={m} value={m}>{m}</option>) : <option value="">请先刷新模型</option>}
                </select>
                <Button variant="outline" size="sm" onClick={() => refreshModels(true)} disabled={modelLoading} className="h-9 text-xs">{modelLoading ? '刷新中' : '刷新'}</Button>
              </div>
            </div>
          </div>
          <div className="flex justify-end"><Button size="sm" onClick={saveApiConfig} disabled={apiSaving} className="h-7 text-xs">{apiSaving ? '保存中...' : '保存'}</Button></div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="py-3 px-4"><CardTitle className="text-sm">安全阈值与自动化</CardTitle></CardHeader>
        <CardContent className="px-4 pb-4">
          <div className="flex flex-wrap items-center gap-6">
            <div className="flex items-center gap-3">
              <span className="text-xs text-gray-600">阈值</span>
              <input type="range" min="0" max="1" step="0.1" value={threshold} onChange={(e) => setThreshold(clamp01(parseFloat(e.target.value)))} className="w-24 h-1.5 bg-gray-200 rounded-lg appearance-none cursor-pointer accent-black" />
              <span className="text-sm font-bold w-8">{threshold.toFixed(1)}</span>
              <Button size="sm" onClick={saveThreshold} disabled={thresholdSaving} className="h-7 text-xs">{thresholdSaving ? '保存中' : '保存'}</Button>
            </div>
            <div className="h-6 w-px bg-gray-200" />
            <div className="flex items-center gap-2">
              <Toggle checked={enabled} disabled={toggleSaving} onChange={(v) => { setEnabled(v); saveAutomation('enabled', v); }} />
              <span className="text-sm">启用AI研判</span>
            </div>
            <div className="flex items-center gap-2">
              <Toggle checked={autoBlock} disabled={toggleSaving} onChange={(v) => { setAutoBlock(v); saveAutomation('auto_block', v); }} />
              <span className="text-sm">自动拦截</span>
            </div>
            <div className="flex items-center gap-2">
              <Toggle checked={autoAddPattern} disabled={toggleSaving} onChange={(v) => { setAutoAddPattern(v); saveAutomation('auto_add_pattern', v); }} />
              <span className="text-sm">自动添加特征</span>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <CardHeader className="py-3 px-4"><CardTitle className="text-sm">研判提示词（额外要求）</CardTitle></CardHeader>
          <CardContent className="space-y-2 px-4 pb-4">
              <p className="text-xs text-gray-500">系统已内置基础研判指令，此处可添加额外的自定义要求</p>
            <textarea value={prompts} onChange={(e) => setPrompts(e.target.value)} className="w-full rounded-md border border-input bg-transparent px-2 py-1.5 text-sm min-h-[200px]" placeholder="例如：对于来自特定国家的请求要更严格审查..." />
            <div className="flex justify-end"><Button size="sm" onClick={savePrompts} disabled={promptsSaving} className="h-7 text-xs">{promptsSaving ? '保存中...' : '保存'}</Button></div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="py-3 px-4"><CardTitle className="text-sm">画像提示词（额外要求）</CardTitle></CardHeader>
          <CardContent className="space-y-2 px-4 pb-4">
              <p className="text-xs text-gray-500">系统已内置基础画像指令，此处可添加额外的自定义要求</p>
            <textarea value={profilePrompts} onChange={(e) => setProfilePrompts(e.target.value)} className="w-full rounded-md border border-input bg-transparent px-2 py-1.5 text-sm min-h-[200px]" placeholder="例如：重点关注某类攻击行为的分析..." />
            <div className="flex justify-end"><Button size="sm" onClick={saveProfilePrompts} disabled={profilePromptsSaving} className="h-7 text-xs">{profilePromptsSaving ? '保存中...' : '保存'}</Button></div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
