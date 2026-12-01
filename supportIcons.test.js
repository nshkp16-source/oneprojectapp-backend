import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { JSDOM } from 'jsdom';

const frontend = fileURLToPath(new URL('../frontend/', import.meta.url));
const supportHtml = readFileSync(`${frontend}support_help.html`, 'utf8');
const iconScript = readFileSync(`${frontend}support-icons.js`, 'utf8');

test('support page pictograms render as dashboard-style line icons, including dynamic content', async () => {
  const dom = new JSDOM(supportHtml, {
    url: 'https://oneprojectapp.example/support_help.html',
    runScripts: 'dangerously',
  });
  const { window } = dom;
  window.eval(iconScript);
  window.opaIcons(window.document.body);

  const textPictograms = () => {
    const walker = window.document.createTreeWalker(window.document.body, window.NodeFilter.SHOW_TEXT);
    const remaining = [];
    let node;
    while ((node = walker.nextNode())) {
      if (node.parentElement.closest('script,style,input,textarea,select,option')) continue;
      for (const match of node.nodeValue.matchAll(/\p{Extended_Pictographic}/gu)) {
        if (match[0] !== '©') remaining.push(match[0]);
      }
    }
    return remaining;
  };

  assert.deepEqual(textPictograms(), []);
  const icons = [...window.document.querySelectorAll('.oi svg')];
  assert.ok(icons.length > 40);
  assert.ok(icons.every(icon => !icon.innerHTML.includes('undefined')));
  assert.match(icons[0].getAttribute('stroke-width'), /^1\.9$/);

  const dynamicText = window.document.createElement('span');
  dynamicText.textContent = '💬';
  window.document.body.appendChild(dynamicText);
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(dynamicText.querySelector('.oi svg') !== null, true);
  assert.deepEqual(textPictograms(), []);
  window.close();
});
