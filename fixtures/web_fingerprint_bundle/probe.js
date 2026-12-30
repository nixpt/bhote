// Synthetic web bundle touching exactly 10 distinct web sources.
// Both scanners must report fingerprint_sweep_count == 10 for this
// directory (see test.sh and host/src/fingerprint.rs tests).
const canvas = document.createElement("canvas");
const ctx = canvas.getContext("2d");
ctx.fillText("probe", 2, 2);
const canvasHash = canvas.toDataURL();

const gl = document.createElement("canvas").getContext("webgl");
const ext = gl.getExtension("WEBGL_debug_renderer_info");
const renderer = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL);

const audio = new OfflineAudioContext(1, 44100, 44100);
const analyser = audio.createAnalyser();

const fontsReady = document.fonts.check("12px sans-serif");
const automated = navigator.webdriver;
const screenInfo = [screen.availWidth, screen.colorDepth, window.devicePixelRatio];
const language = navigator.language;

navigator.sendBeacon("/device_check?pre_login=1", JSON.stringify({
  canvasHash, renderer, fontsReady, automated, screenInfo, language,
}));
console.log(analyser.frequencyBinCount);
