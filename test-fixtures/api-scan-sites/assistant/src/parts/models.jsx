import { useState } from 'preact/hooks';
import { useAway } from '../lib/hooks.js';
import { useModels } from '../lib/models.js';
import { Icon } from './icons.jsx';

export function ModelPicker() {
  const { models, model, open: free, choose } = useModels();
  const [open, setOpen] = useState(false);
  const box = useAway(open, () => setOpen(false));
  return (
    <div class="picker" ref={box}>
      <button type="button" aria-haspopup="listbox" aria-expanded={open} aria-label={`Model ${model ? model.name : ''}`} disabled={!model} onClick={() => setOpen(!open)}>
        {model ? model.name : 'Model'}<Icon name="down" size={15} />
      </button>
      {open && (
        <div class="menu up" role="listbox" aria-label="Model">
          {models.map((one) => (
            <button key={one.id} type="button" role="option" aria-selected={one === model} disabled={!free(one)} onClick={() => { choose(one.id); setOpen(false); }}>
              <span><strong>{one.name}</strong><small>{free(one) ? one.about : 'Log in to use this model'}</small></span>
              {one === model && <Icon name="check" />}
              {!free(one) && <Icon name="lock" />}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
