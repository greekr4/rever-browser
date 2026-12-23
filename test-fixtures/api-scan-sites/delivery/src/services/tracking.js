import { service } from './http.js';

const tracking = service('tracking', { signed: true });

export const getDelivery = (id) => tracking.get(`/deliveries/${id}`);
export const shareDelivery = (id) => tracking.post(`/deliveries/${id}/share`);
export const rateDelivery = (id, stars, note) => tracking.post(`/deliveries/${id}/rating`, { stars, note });
export const getShared = (token) => tracking.get(`/shared/${token}`);
