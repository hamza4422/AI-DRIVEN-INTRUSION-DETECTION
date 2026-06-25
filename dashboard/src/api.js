import axios from 'axios';
const HOST = window.location.hostname;
export const API_BASE = `http://${HOST}:8000/api`;
export const WS_BASE  = `ws://${HOST}:8000/ws`;
const api = axios.create({ baseURL: API_BASE, timeout: 15000 });

export default {
  getStats            : ()               => api.get('/dashboard/stats/'),
  getStatsInterval    : (interval='1D')  => api.get('/dashboard/stats-interval/', { params: { interval } }),
  getHourly           : ()               => api.get('/dashboard/hourly/'),
  getTraffic          : (interval='1D')  => api.get('/dashboard/traffic/', { params: { interval } }),
  getAttackTypes      : ()               => api.get('/dashboard/attack-types/'),
  getEntityTypes      : ()               => api.get('/dashboard/entity-types/'),
  getMLStatus         : ()               => api.get('/ml/status/'),

  getAlerts           : (p={})           => api.get('/alerts/',              { params: p }),
  getAlert            : (id)             => api.get(`/alerts/${id}/`),
  updateAlert         : (id, d)          => api.patch(`/alerts/${id}/`, d),
  deleteAlert         : (id)             => api.delete(`/alerts/${id}/`),
  addAlertNote        : (id, n)          => api.post(`/alerts/${id}/note/`,  { note: n }),
  bulkDeleteAlerts    : (scope, attack)  => api.delete('/alerts/bulk-delete/', { data: { scope, attack_type: attack } }),

  getCases            : (p={})           => api.get('/cases/',               { params: p }),
  getCase             : (id)             => api.get(`/cases/${id}/`),
  updateCase          : (id, d)          => api.patch(`/cases/${id}/`, d),
  addCaseNote         : (id, n)          => api.post(`/cases/${id}/note/`,   { note: n }),
  deleteCase          : (id)             => api.delete(`/cases/${id}/`),

  getEntities         : (p={})           => api.get('/entities/',            { params: p }),
  getEntity           : (id)             => api.get(`/entities/${id}/`),
  blockEntity         : (id)             => api.post(`/entities/${id}/block/`),
  unblockEntity       : (id)             => api.post(`/entities/${id}/unblock/`),

  getBlockedIPs       : ()               => api.get('/blocked-ips/'),
  blockIPManual       : (ip, reason)     => api.post('/blocked-ips/add/',    { ip_address: ip, reason }),
  unblockIP           : (ip)             => api.delete('/blocked-ips/add/',  { data: { ip_address: ip } }),

  getAutoBlockStatus  : ()               => api.get('/settings/auto-block/'),
  setAutoBlock        : (enabled)        => api.post('/settings/auto-block/', { enabled }),

  systemReset         : ()               => api.delete('/system/reset/'),

  getProxyConfig      : ()               => api.get('/proxy/config/'),
  setProxyConfig      : (target_url)     => api.post('/proxy/config/', { target_url }),
  resetProxyConfig    : ()               => api.delete('/proxy/config/'),
  testProxyTarget     : (target_url)     => api.post('/proxy/test/', { target_url }),

  trainModel          : (d)              => api.post('/ml/train/', d),
  getTrainStatus      : ()               => api.get('/ml/train/status/'),
  setThreshold        : (t)              => api.post('/ml/threshold/',        { threshold: t }),

  getActivity         : ()               => api.get('/activity/'),
  exportCSV           : ()               => `${API_BASE}/export/csv/`,
};

export const connectWS = (path, onMsg, onOpen) => {
  const ws = new WebSocket(`${WS_BASE}${path}`);
  ws.onopen    = () => onOpen?.();
  ws.onmessage = (e) => { try { onMsg(JSON.parse(e.data)); } catch {} };
  ws.onclose   = () => {};
  ws.onerror   = () => {};
  return ws;
};