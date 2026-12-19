export function startAmbient(canvas) {
  const reduce = matchMedia('(prefers-reduced-motion: reduce)');
  const gl = canvas.getContext('webgl', { alpha: false, antialias: false, depth: false, stencil: false, preserveDrawingBuffer: true, powerPreference: 'low-power' });
  if (!gl) { canvas.hidden = true; return; }
  const vertex = [
    'attribute vec2 a_position;',
    'varying vec2 v_uv;',
    'void main(){v_uv=a_position*.5+.5;gl_Position=vec4(a_position,0.,1.);}',
  ].join('\n');
  const fragment = [
    'precision highp float;',
    'varying vec2 v_uv;',
    'uniform vec2 u_resolution;',
    'uniform vec2 u_pointer;',
    'uniform float u_time;',
    'uniform sampler2D u_grain;',
    'void main(){',
    'vec2 uv=v_uv;',
    'vec2 center=vec2(.51,.50)+(u_pointer-vec2(.5))*.022;',
    'vec2 p=(uv-center)*vec2(u_resolution.x/u_resolution.y,1.);',
    'float r=length(p);',
    'float a=atan(p.y+.015*sin(p.x*7.+u_time*.04),p.x+.012*cos(p.y*8.));',
    'float t=u_time*.11;',
    'float petal=pow(.5+.5*sin(a*3.+sin(r*5.-t)*.50+t*.22),1.45);',
    'float haze=exp(-r*r*8.0);',
    'vec3 aqua=mix(vec3(.28,.74,.70),vec3(.27,.70,.67),.5+.5*sin(uv.x*4.+uv.y*3.+t));',
    'vec3 color=mix(aqua,vec3(.56,.61,.59),haze*.25);',
    'color=mix(color,vec3(.78,.42,.50),petal*haze*.80);',
    'float rays=exp(-abs(sin(a*3.+t*.2))*8.)*exp(-r*2.7);',
    'color=mix(color,aqua,rays*.45);',
    'float grain=(texture2D(u_grain,gl_FragCoord.xy/256.+vec2(floor(u_time*6.)/256.,0.)).r-.5)*.055;',
    'gl_FragColor=vec4(color+grain,1.);',
    '}',
  ].join('\n');
  function shader(type, source) {
    const item = gl.createShader(type);
    gl.shaderSource(item, source); gl.compileShader(item);
    if (!gl.getShaderParameter(item, gl.COMPILE_STATUS)) throw new Error('Shader unavailable');
    return item;
  }
  let program;
  try {
    program = gl.createProgram();
    gl.attachShader(program, shader(gl.VERTEX_SHADER, vertex));
    gl.attachShader(program, shader(gl.FRAGMENT_SHADER, fragment));
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) throw new Error('Program unavailable');
  } catch { canvas.hidden = true; return; }
  gl.useProgram(program);
  const noise = new Uint8Array(256 * 256);
  let seed = 81327;
  for (let index = 0; index < noise.length; index++) {
    seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5;
    noise[index] = seed & 255;
  }
  const texture = gl.createTexture();
  gl.activeTexture(gl.TEXTURE0);
  gl.bindTexture(gl.TEXTURE_2D, texture);
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.LUMINANCE, 256, 256, 0, gl.LUMINANCE, gl.UNSIGNED_BYTE, noise);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.REPEAT);
  gl.uniform1i(gl.getUniformLocation(program, 'u_grain'), 0);
  const buffer = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1,3,-1,-1,3]), gl.STATIC_DRAW);
  const position = gl.getAttribLocation(program, 'a_position');
  gl.enableVertexAttribArray(position); gl.vertexAttribPointer(position, 2, gl.FLOAT, false, 0, 0);
  const resolution = gl.getUniformLocation(program, 'u_resolution');
  const time = gl.getUniformLocation(program, 'u_time');
  const pointer = gl.getUniformLocation(program, 'u_pointer');
  let frame = null, last = -100, epoch = performance.now(), count = 0;
  let target = { x: .5, y: .5 }, current = { x: .5, y: .5 };
  function size() {
    const ratio = Math.min(devicePixelRatio || 1, 1.5);
    canvas.width = Math.round(innerWidth * ratio);
    canvas.height = Math.round(innerHeight * ratio);
    gl.viewport(0, 0, canvas.width, canvas.height);
  }
  function draw(now) {
    if (now - last >= 32 || reduce.matches) {
      last = now;
      current.x += (target.x - current.x) * .035;
      current.y += (target.y - current.y) * .035;
      gl.uniform2f(resolution, canvas.width, canvas.height);
      gl.uniform2f(pointer, reduce.matches ? .5 : current.x, reduce.matches ? .5 : current.y);
      gl.uniform1f(time, reduce.matches ? 0 : (now - epoch) / 1000);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
      canvas.dataset.frame = String(++count);
    }
    frame = !reduce.matches && !document.hidden ? requestAnimationFrame(draw) : null;
  }
  function restart() {
    if (frame !== null) cancelAnimationFrame(frame);
    frame = null; last = -100;
    size(); draw(performance.now());
  }
  window.addEventListener('resize', restart, { passive: true });
  window.addEventListener('pointermove', event => {
    target = { x: event.clientX / innerWidth, y: 1 - event.clientY / innerHeight };
  }, { passive: true });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden && frame !== null) { cancelAnimationFrame(frame); frame = null; }
    else if (!document.hidden) restart();
  });
  reduce.addEventListener('change', restart);
  restart();
}
