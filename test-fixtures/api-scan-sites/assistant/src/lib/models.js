import { useEffect } from 'preact/hooks';
import { get, session } from './client.js';
import { kept, store } from './store.js';

const list = store({ models: [], standard: '' });
const chosen = kept('assistant.model', '');
let asked = null;

/** The models and the one that answers next. */
export function useModels() {
  const { models, standard } = list.use();
  const id = chosen.use();
  const who = session.use();
  useEffect(() => {
    asked = asked || get('/models').then(list.set, () => { asked = null; });
  }, []);
  const open = (model) => who || !model.account;
  const model = models.find((one) => one.id === id && open(one)) || models.find((one) => one.id === standard);
  return { models, model, open, choose: chosen.set };
}
export const nameOf = (id) => list.get().models.find((model) => model.id === id)?.name || '';
