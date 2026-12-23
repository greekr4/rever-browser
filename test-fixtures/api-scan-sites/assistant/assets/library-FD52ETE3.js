import{l as a}from"./chunk-AM6AAO6E.js";var p=`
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
`,t=(r,e,...o)=>{let n=Object.assign(document.createElement(r),e);return n.append(...o),n},s=class extends HTMLElement{constructor(){super(),this.attachShadow({mode:"open"}),this.kinds=t("div",{className:"kinds"}),this.list=t("ul",{});let e=t("button",{type:"button",className:"close",ariaLabel:"Close the library",onclick:()=>this.leave()});e.innerHTML='<svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M5 5l10 10M15 5L5 15"/></svg>',this.shadowRoot.append(t("style",{textContent:p}),t("header",{},t("h2",{textContent:"Prompt library"}),e),this.kinds,this.list),this.key=o=>o.key==="Escape"&&this.leave()}connectedCallback(){this.setAttribute("role","dialog"),this.setAttribute("aria-label","Prompt library"),addEventListener("keydown",this.key),this.show(),this.shadowRoot.querySelector(".close").focus()}disconnectedCallback(){removeEventListener("keydown",this.key)}leave(){this.dispatchEvent(new CustomEvent("leave"))}say(e,o){let n=t("li",{className:"say"},`${e} `);o&&n.append(t("button",{type:"button",textContent:"Try again",onclick:o})),this.list.replaceChildren(n)}async show(e){this.wanted=e,this.list.childElementCount||this.say("Loading prompts");try{let{categories:o,prompts:n}=await a("/prompts",{category:e});if(this.wanted!==e)return;this.kinds.childElementCount||this.kinds.append(...["All",...o].map(i=>t("button",{type:"button",textContent:i,onclick:()=>this.show(i==="All"?void 0:i)})));for(let i of this.kinds.children)i.setAttribute("aria-pressed",i.textContent===(e||"All"));this.list.replaceChildren(...n.map(({title:i,about:l,text:d})=>t("li",{},t("button",{type:"button",onclick:()=>this.dispatchEvent(new CustomEvent("pick",{detail:d}))},t("strong",{textContent:i}),t("small",{textContent:l}))))),this.list.scrollTop=0}catch(o){this.say(o.message,()=>this.show(e))}}};customElements.define("prompt-library",s);
