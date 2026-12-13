// Keep the authored cascade intact. WordPress enqueues these sections in source order.
module.exports = function adminStyleLoader(source) {
  const name = this.resourceQuery.slice(1);
  const sections = source.split(/^\/\* webcare-style: ([a-z-]+) \*\/\r?$/gm);
  if (sections[0].trim() || sections.indexOf(name) < 1 || sections.indexOf(name) !== sections.lastIndexOf(name)) {
    throw new Error('Invalid admin stylesheet section: ' + name);
  }
  return sections[sections.indexOf(name) + 1];
};
