import axios from 'axios';

const api = axios.create({
  baseURL: '/api',
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    const message =
      error.response?.data?.detail ||
      error.response?.data?.message ||
      error.message ||
      'An unexpected error occurred';
    console.error('[API Error]', message);
    return Promise.reject(error);
  }
);

// Dashboard
export const getDashboardStats = () => api.get('/dashboard/stats');
export const getAlerts = () => api.get('/dashboard/alerts');
export const getHistory = (params) => api.get('/dashboard/history', { params });

// Email
export const scanEmail = (data) => api.post('/emails/scan', data);
export const getEmails = (params) => api.get('/emails', { params });
export const getEmail = (id) => api.get(`/emails/${id}`);

// URL
export const scanURL = (data) => api.post('/urls/scan', data);
export const getURLScans = (params) => api.get('/urls', { params });
export const getURLScan = (id) => api.get(`/urls/${id}`);

// Headers
export const analyzeHeaders = (data) => api.post('/headers/analyze', data);

// Gmail
export const getGmailStatus = () => api.get('/gmail/status');
export const startGmailAuth = () => api.get('/gmail/auth');
export const fetchGmailEmails = () => api.post('/gmail/fetch');

// Network
export const getNetworkStatus = () => api.get('/network/status');
export const getNetworkEvents = (params) => api.get('/network/events', { params });
export const startCapture = () => api.post('/network/start');
export const stopCapture = () => api.post('/network/stop');

// Website
export const analyzeWebsite = (data) => api.post('/websites/analyze', data);

// Vulnerability
export const scanVulnerability = (data) => api.post('/vuln/scan', data);

export default api;
