const attackTypeMap: Record<string, string> = {
  sql_injection: 'SQL注入',
  xss: '跨站脚本',
  command_injection: '命令注入',
  code_injection: '代码注入',
  path_traversal: '目录遍历',
  lfi: '本地文件包含',
  rfi: '远程文件包含',
  file_upload: '恶意文件上传',
  rce: '远程代码执行',
  ssti: '模板注入',
  deserialization: '反序列化漏洞',
  ldap_injection: 'LDAP注入',
  ssrf: '服务端请求伪造',
  csrf: '跨站请求伪造',
  brute_force: '暴力破解',
  bad_bot: '恶意爬虫/机器人',
  malicious_crawler: '恶意爬虫',
  scanner: '漏洞扫描',
  webshell: 'WebShell',
  data_exfiltration: '数据窃取',
  dos: '拒绝服务',
  waf_bypass: 'WAF绕过',
  info_disclosure: '信息泄露',
  sensitive_file: '路径穿越/敏感文件',
  circuit_breaker: '熔断封禁',
  generic: '通用攻击',
  resource_probing: '资源探测',
  unknown: '未知',
  "": '未知',
};

export function getAttackTypeLabel(code?: string): string {
  const key = String(code || '').trim().toLowerCase();
  if (!key) return '未知';
  return attackTypeMap[key] || key;
}
