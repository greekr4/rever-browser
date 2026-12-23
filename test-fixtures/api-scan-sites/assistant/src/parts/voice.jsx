import { useRef, useState } from 'preact/hooks';
import { post } from '../lib/client.js';
import { Icon } from './icons.jsx';

/** Holds a recording and turns it into text for the message box. */
export default function Voice({ onText }) {
  const [on, setOn] = useState(false);
  const recorder = useRef(null);
  const start = async () => {
    const sound = await navigator.mediaDevices.getUserMedia({ audio: true });
    const parts = [];
    recorder.current = new MediaRecorder(sound);
    recorder.current.ondataavailable = ({ data }) => parts.push(data);
    recorder.current.onstop = async () => {
      sound.getTracks().forEach((track) => track.stop());
      setOn(false);
      const form = new FormData();
      form.append('audio', new Blob(parts, { type: recorder.current.mimeType }), 'speech.webm');
      form.append('language', navigator.language.slice(0, 2));
      onText((await post('/voice/transcripts', form)).text);
    };
    recorder.current.start();
    setOn(true);
  };
  return (
    <button type="button" class="round" aria-pressed={on} aria-label={on ? 'Stop recording' : 'Speak'} onClick={() => (on ? recorder.current.stop() : start())}><Icon name="mic" /></button>
  );
}
