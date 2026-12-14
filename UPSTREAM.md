# Upstream Servo bug: WebGL2 `texSubImage2D(..., srcData, srcOffset)` overload is missing

This file is working notes for writing an upstream Servo report/PR by hand. It is not
committed and must not be submitted to Servo as-is: Servo forbids LLM-written code and
prose, so the owner writes the actual issue/PR. Everything below is a root-cause
description and a minimized test case (minimized test cases are allowed).

## Symptom

CanvasKit (Skia compiled to WASM + WebGL2) draws no readable text on the GPU backend:
glyphs are positioned correctly but every glyph is filled with noise. Shapes and
gradients render fine; the software (CPU) surface renders text fine.

## Root cause

The WebGL2 entry point

```
texSubImage2D(target, level, xoffset, yoffset, width, height,
              format, type, ArrayBufferView srcData, GLuint srcOffset)
```

is not implemented. In `WebGL2RenderingContext.webidl` this overload is **commented
out** (only the WebGL1-style `texSubImage2D(..., ArrayBufferView? pixels)` without a
`srcOffset` is active). So a call with 10 arguments binds to the 9-argument overload and
the trailing `srcOffset` is silently dropped; the upload then reads from the start of
`srcData` instead of `srcData + srcOffset * elementSize`.

Emscripten/CanvasKit uploads every glyph-mask tile from its single WASM heap buffer with
exactly this call — a full-heap `Uint8Array` plus a byte `srcOffset` to the tile. With
`srcOffset` ignored, each glyph reads unrelated heap bytes, so the R8 glyph atlas fills
with garbage and text renders as noise.

Note: `texImage2D(..., srcData, srcOffset)` IS implemented and correct; only the
`texSubImage2D` counterpart is missing. The fix mirrors the `texImage2D` one.

## Where (symbols; confirm line numbers against current main)

Servo main layout (equivalent to the crates we patch, `servo-script` /
`servo-script-bindings` 0.9.0):

- `components/script_bindings/webidls/WebGL2RenderingContext.webidl` — the
  `texSubImage2D(..., ArrayBufferView srcData, GLuint srcOffset)` overload is commented
  out (search for the three commented `//void texSubImage2D(...)` lines; the srcData +
  srcOffset one is the target). The matching `texImage2D(..., srcData, srcOffset)` right
  above it is active.
- `components/script_bindings/codegen/Bindings.conf` — the `WebGL2RenderingContext`
  `no_gc` list includes `TexImage2D____`, `TexSubImage2D`, `TexSubImage2D_` but would
  need the new overload's generated name added so the dispatcher passes the `&NoGC`
  argument. (Without this the generated glue calls the native method with one argument
  too few and the crate fails to compile.)
- `components/script/dom/webgl2renderingcontext.rs` — `fn TexImage2D____` is the working
  model (takes `src_data: CustomAutoRooterGuard<ArrayBufferView>` + `src_offset: u32`,
  computes `src_byte_offset = src_offset * src_elem_size`, and slices
  `src_data_slice[src_byte_offset..]`). The new `texSubImage2D` overload needs the same
  treatment, calling the base `tex_sub_image_2d` (adapted for `xoffset`/`yoffset` and no
  internal format / border).
- `components/script/dom/webglrenderingcontext.rs` — the base `tex_sub_image_2d` helper
  is private there while the analogous `tex_image_2d` is `pub(crate)`; it needs to be
  `pub(crate)` for the WebGL2 overload to call it (an existing asymmetry).

## Minimized repro (no CanvasKit, pure WebGL2)

Serve over http (file:// may be blocked). Expected in a conformant browser: `40,235,235`.
Servo prints `255,255,255` (reads the garbage at the buffer start, i.e. srcOffset ignored).

```html
<!doctype html><canvas id="c" width="800" height="200"></canvas><script>
const gl = document.getElementById('c').getContext('webgl2');
const vs='#version 300 es\nin vec2 p;out vec2 uv;void main(){uv=p*0.5+0.5;gl_Position=vec4(p,0.,1.);}';
const fs='#version 300 es\nprecision highp float;uniform sampler2D t;in vec2 uv;out vec4 o;'
  +'void main(){vec2 a=vec2(mix(0.,256.,uv.x),mix(0.,32.,uv.y))/512.;o=vec4(texture(t,a).rrr,1.);}';
function sh(tp,s){const x=gl.createShader(tp);gl.shaderSource(x,s);gl.compileShader(x);return x;}
const pr=gl.createProgram();gl.attachShader(pr,sh(gl.VERTEX_SHADER,vs));gl.attachShader(pr,sh(gl.FRAGMENT_SHADER,fs));gl.linkProgram(pr);gl.useProgram(pr);
const b=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,b);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,3,-1,-1,3]),gl.STATIC_DRAW);
const loc=gl.getAttribLocation(pr,'p');gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,2,gl.FLOAT,false,0,0);
const W=256,H=32,OFF=50000;
const heap=new Uint8Array(OFF+W*H+1000); heap.fill(255,0,OFF);
for(let y=0;y<H;y++)for(let x=0;x<W;x++) heap[OFF+y*W+x]=((Math.floor(x/8)%2)?40:235);
const tex=gl.createTexture();gl.activeTexture(gl.TEXTURE0);gl.bindTexture(gl.TEXTURE_2D,tex);
gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.NEAREST);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.NEAREST);
gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE);
gl.pixelStorei(gl.UNPACK_ALIGNMENT,1);
gl.texStorage2D(gl.TEXTURE_2D,1,gl.R8,512,512);
gl.texSubImage2D(gl.TEXTURE_2D,0,0,0,W,H,gl.RED,gl.UNSIGNED_BYTE,heap,OFF); // 10-arg: srcData + srcOffset
gl.viewport(0,0,800,200);gl.clear(gl.COLOR_BUFFER_BIT);gl.drawArrays(gl.TRIANGLES,0,3);
const rd=x=>{const px=new Uint8Array(4);gl.readPixels(x,100,1,1,gl.RGBA,gl.UNSIGNED_BYTE,px);return px[0];};
document.title='samples='+rd(40)+','+rd(120)+','+rd(200)+' (ok=40,235,235; bug=255,255,255)';
</script>
```

A matching `texImage2D(..., srcData, srcOffset)` version of the same test passes on Servo
today, which isolates the gap to `texSubImage2D`.

## How to verify a fix

1. The repro above prints `samples=40,235,235` instead of `255,255,255`.
2. A CanvasKit WebGL2 page (`CanvasKitInit` -> `MakeWebGLCanvasSurface` -> `drawText`)
   shows readable text instead of noise.
3. Existing WebGL conformance texSubImage2D tests still pass.

## Related but separate (not this bug)

- Servo's WebGL2 exposes only `WEBGL_debug_renderer_info` (Chrome exposes ~37, including
  the float extensions from servo/servo#50234). CanvasKit does not query the float
  extensions for plain text, so they are not the cause of the text noise, but they are a
  separate gap.
- CanvasKit frame rate on Servo is low (~8-15 fps vs 60); likely per-frame WebGL
  IPC/compositor overhead, unrelated to this fix.
