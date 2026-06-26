import axios, { InternalAxiosRequestConfig, AxiosResponse, AxiosError } from 'axios';

const api = axios.create({
  baseURL: '/admin/api',
  timeout: 30000,
});

// 请求拦截器
api.interceptors.request.use(
  (config: InternalAxiosRequestConfig) => {
    const token = localStorage.getItem('token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error: AxiosError) => {
    return Promise.reject(error);
  }
);

// 响应拦截器
api.interceptors.response.use(
  (response: AxiosResponse) => {
    // 后端返回格式为 { data: ... }，需要解包
    const resData = response.data;
    // 如果有 data 字段
    if (resData && typeof resData === 'object' && 'data' in resData) {
      // 检查是否有除 data 以外的其他字段（如 total, page 等分页信息）
      const keys = Object.keys(resData);
      if (keys.length > 1) {
        // 有其他字段，返回整个对象（分页响应）
        return resData;
      }
      // 只有 data 字段，返回 data 内容
      return resData.data;
    }
    // 否则直接返回（比如登录接口直接返回 token）
    return resData;
  },
  (error: AxiosError) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token');
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);

export default api;
