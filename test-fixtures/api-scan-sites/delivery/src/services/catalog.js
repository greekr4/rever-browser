import { service } from './http.js';

const catalog = service('catalog');

export const suggestAddresses = (text, signal) => catalog.get('/geo/suggest', { q: text }, { signal });
export const getKitchens = () => catalog.get('/kitchens');
export const getPlaces = (filters) => catalog.get('/places', filters);
export const getMenu = (slug) => catalog.get(`/places/${slug}/menu`);
export const getReviews = (slug, cursor) => catalog.get(`/places/${slug}/reviews`, { cursor });
export const getOptions = (dish) => catalog.get(`/dishes/${dish}/options`);
