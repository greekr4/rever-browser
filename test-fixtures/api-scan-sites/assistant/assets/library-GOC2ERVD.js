import{l as n}from"./chunk-AM6AAO6E.js";var c=`
:host { position: fixed; inset: 0 0 0 auto; z-index: 30; width: min(400px, 100vw); background: var(--sheet); color: var(--ink); border-left: 1px solid var(--line); box-shadow: -18px 0 50px rgb(8 24 20 / .16); display: flex; flex-direction: column; font: inherit; }
* { box-sizing: border-box; margin: 0; }
button { font: inherit; color: inherit; cursor: pointer; border: 0; background: none; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
header { display: flex; align-items: center; justify-content: space-between; padding: 18px 16px 12px 22px; }
h2 { font-size: 20px; font-weight: 600; }
.close { width: 34px; height: 34px; border-radius: 50%; display: grid; place-items: center; color: var(--soft); }
.close:hover { background: var(--tint); }
.kinds { display: flex; flex-wrap: wrap; gap: 6px; padding: 0 20px 16px; border-bottom: 1px solid var(--line); }
.kinds button { padding: 5px 12px; border-radius: 99px; border: 1px solid var(--line); font-size: 14px; }
.kinds button[aria-pressed=true] { background: var(--accent); color: var(--on-accent); border-color: var(--accent); }
ul { list-style: none; padding: 8px 12px 24px; overflow-y: auto; flex: 1; }
li button { width: 100%; text-align: left; padding: 11px 12px; border-radius: 10px; display: block; }
li button:hover { background: var(--tint); }
strong { display: block; font-weight: 600; }
small { color: var(--soft); font-size: 14px; }
.say { padding: 22px; color: var(--soft); }
.say button { color: var(--accent); text-decoration: underline; padding: 0; }
`,i=(a,t,...e)=>{let s=Object.assign(document.createElement(a),t);return s.append(...e),s},r=class extends HTMLElement{constructor(){super(),this.attachShadow({mode:"open"}),this.kinds=i("div",{className:"kinds"}),this.list=i("ul",{});let t=i("button",{type:"button",className:"close",ariaLabel:"Close the library",onclick:()=>this.leave()});t.innerHTML='<svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M5 5l10 10M15 5L5 15"/></svg>',this.shadowRoot.append(i("style",{textContent:c}),i("header",{},i("h2",{textContent:"Prompt library"}),t),this.kinds,this.list),this.key=e=>e.key==="Escape"&&this.leave()}connectedCallback(){this.setAttribute("role","dialog"),this.setAttribute("aria-label","Prompt library"),addEventListener("keydown",this.key),this.show(),this.shadowRoot.querySelector(".close").focus()}disconnectedCallback(){removeEventListener("keydown",this.key)}leave(){this.dispatchEvent(new CustomEvent("leave"))}say(t,e){let s=i("li",{className:"say"},`${t} `);e&&s.append(i("button",{type:"button",textContent:"Try again",onclick:e})),this.list.replaceChildren(s)}async show(t){this.wanted=t,this.list.childElementCount||this.say("Loading prompts");try{let{categories:e,prompts:s}=await n("/prompts",{category:t});if(this.wanted!==t)return;this.kinds.childElementCount||this.kinds.append(...["All",...e].map(o=>i("button",{type:"button",textContent:o,onclick:()=>this.show(o==="All"?void 0:o)})));for(let o of this.kinds.children)o.setAttribute("aria-pressed",o.textContent===(t||"All"));this.list.replaceChildren(...s.map(({id:o,title:l,about:d})=>i("li",{},i("button",{type:"button",onclick:()=>this.pick(o)},i("strong",{textContent:l}),i("small",{textContent:d}))))),this.list.scrollTop=0}catch(e){this.say(e.message,()=>this.show(t))}}async pick(t){try{let{text:e}=await n(`/prompts/${t}`);this.dispatchEvent(new CustomEvent("pick",{detail:e}))}catch(e){this.say(e.message,()=>this.show(this.wanted))}}};customElements.define("prompt-library",r);
