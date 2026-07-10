// Mounts the root Svelte component into <div id="app">. Kept as small as
// possible — all UI lives in App.svelte.

import './app.css';
import { mount } from 'svelte';
import App from './App.svelte';

const target = document.getElementById('app');
if (!target) {
  throw new Error('DCENT_Toolbox desktop: missing #app mount node in index.html');
}

const app = mount(App, { target });

export default app;
