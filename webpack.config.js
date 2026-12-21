require('./scripts/verify-admin-routes');
const defaultConfig = require('@wordpress/scripts/config/webpack.config');
const path = require('path');
const { createHash } = require('node:crypto');
const fs = require('fs');

const styles = path.resolve(__dirname, 'src/index.css');
const sections = fs.readFileSync(styles, 'utf8').matchAll(/^\/\* webcare-style: ([a-z-]+) \*\/\r?$/gm);

const styleEntries = {
  dashboard: path.resolve(__dirname, 'src/components/DashboardOverview.css'),
  ...Object.fromEntries(Array.from(sections, ([, name]) => [name, styles + '?' + name])),
};

// WordPress needs the cascade order and a version per LTR/RTL pair, not JS for CSS-only entries.
function adminStyles(compiler) {
  const { Compilation, sources } = compiler.webpack;
  compiler.hooks.thisCompilation.tap('AdminStyles', compilation => {
    compilation.hooks.processAssets.tap(
      { name: 'AdminStyles', stage: Compilation.PROCESS_ASSETS_STAGE_REPORT },
      () => {
        const versions = [];
        for (const name of Object.keys(styleEntries)) {
          const hash = createHash('sha256');
          for (const suffix of ['.css', '-rtl.css']) {
            hash.update(compilation.getAsset(name + suffix).source.buffer());
          }
          versions.push("    '" + name + "' => '" + hash.digest('hex').slice(0, 16) + "',");
          compilation.deleteAsset(name + '.js');
          compilation.deleteAsset(name + '.asset.php');
        }
        const php = "<?php\nreturn [\n" + versions.join('\n') + "\n];\n";
        compilation.emitAsset('admin-styles.asset.php', new sources.RawSource(php));
      },
    );
  });
}

module.exports = {
  ...defaultConfig,
  entry: {
    admin: path.resolve(__dirname, 'src/entries/admin.ts'),
    ...styleEntries,
  },
  plugins: [...defaultConfig.plugins, adminStyles],
  module: {
    ...defaultConfig.module,
    rules: [
      ...defaultConfig.module.rules,
      {
        test: /[\\/]src[\\/]index\.css$/,
        enforce: 'pre',
        loader: path.resolve(__dirname, 'scripts/admin-style-loader.js'),
      },
    ],
  },
  output: {
    ...defaultConfig.output,
    filename: '[name].js',
    chunkFilename: 'part-[name].[contenthash:10].js',
    publicPath: 'auto',
    path: path.resolve(__dirname, 'build'),
  },
  optimization: {
    ...defaultConfig.optimization,
    runtimeChunk: false,
    splitChunks: {
      chunks: 'async',
      minSize: 12000,
      maxSize: 180000,
      cacheGroups: {
        icons: {
          test: /[\\/]node_modules[\\/]lucide-react[\\/]/,
          name: 'icons',
          enforce: true,
        },
      },
    },
  },
};
