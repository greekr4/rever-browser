// Turns JSX into plain calls. The options hold esbuild and what to do with a file.
module.exports = function transform(source) {
  const done = this.async();
  const { esbuild, ...options } = this.getOptions();
  esbuild.transform(source, options).then(({ code }) => done(null, code), done);
};
