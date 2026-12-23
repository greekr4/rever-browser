import { service } from './http.js';

const orders = service('orders', { signed: true });
const basket = (id) => `/baskets/${id}`;

export const openBasket = (place, line) => orders.post('/baskets', { place, ...line });
export const getBasket = (id) => orders.get(basket(id));
export const addLine = (id, line) => orders.post(`${basket(id)}/lines`, line);
export const changeLine = (id, line, quantity) => orders.patch(`${basket(id)}/lines/${line}`, { quantity });
export const applyVoucher = (id, code) => orders.put(`${basket(id)}/voucher`, { code });
export const getSlots = (id) => orders.get(`${basket(id)}/slots`);
export const openGroup = (id, name, limit) => orders.post(`${basket(id)}/group`, { name, limit });

export const signIn = (email, password) => orders.post('/sessions', { email, password });
export const getOrders = (cursor) => orders.get('/me/orders', { cursor });
export const getAddresses = () => orders.get('/me/addresses');
export const deleteAccount = () => orders.remove('/me');

export const placeOrder = (order, key) => orders.post('/orders', order, { headers: { 'Idempotency-Key': key } });
export const orderAgain = (id) => orders.post(`/orders/${id}/reorder`);
