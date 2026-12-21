const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const labels = fs.readFileSync(path.resolve(__dirname,'../src/utils/routeLabels.ts'),'utf8');
const routes = require('../includes/Admin/routes.json');

function checkLabel(text) {
  assert.ok(typeof text === 'string' && text.trim() && labels.includes('case ' + JSON.stringify(text) + ':'),
    'Add a translatable label for ' + text);
}

function ids(items, parent, defaultId) {
  const seen = new Set();
  for (const item of items) {
    assert.match(item.id,/^[a-z0-9_-]+$/);
    assert.ok(!seen.has(item.id), 'Duplicate destination ' + parent + ' / ' + item.id);
    seen.add(item.id);
    checkLabel(item.label || item.menu_title);
    if (item.group) checkLabel(item.group);
    if (item.search) assert.ok(item.search.every(value => typeof value === 'string' && value.trim().length > 0));
  }
  if (defaultId !== undefined) assert.ok(items.length ? seen.has(defaultId) : !defaultId, 'Invalid default in ' + parent);
  return seen;
}

ids(routes.pillars,'admin');
for (const page of routes.pillars) {
  const tabs = ids(page.tabs,page.id,page.default_tab);
  if (page.actions) {
    ids(page.actions,page.id);
    for (const action of page.actions) {
      assert.equal(page.id,'webcare-pro-security');
      assert.equal(action.id,'rescue');
      assert.deepEqual(action.extra,{rescue:1});
    }
  }
  for (const [name, target] of Object.entries(page.aliases || {})) {
    assert.ok(!tabs.has(name) && tabs.has(target), 'Unknown tab or shadowed alias ' + name);
  }
  for (const tab of page.tabs) {
    const children = tab.sections || [];
    const canonical = ids(children,page.id + '/' + tab.id,tab.default_section || '');
    const views = new Set();
    for (const child of children) {
      const view = child.view || child.id;
      assert.ok(!views.has(view) && (!child.view || !canonical.has(view)), 'Ambiguous view ' + view);
      views.add(view);
    }
  }
}
