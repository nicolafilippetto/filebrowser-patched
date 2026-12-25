import fs from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { defineConfig, type Plugin } from "vite";
import vue from "@vitejs/plugin-vue";
import VueI18nPlugin from "@intlify/unplugin-vue-i18n/vite";
import legacy from "@vitejs/plugin-legacy";
import { compression } from "vite-plugin-compression2";

// The languages, themes and workers that the editor loads when it needs them.
// The server only serves scripts from their compressed version.
const aceFiles = (): Plugin => ({
  name: "ace-files",
  apply: "build",
  generateBundle() {
    const root = path.resolve(__dirname, "node_modules/ace-builds");
    const { version } = JSON.parse(
      fs.readFileSync(path.join(root, "package.json"), "utf8")
    );
    const files = path.join(root, "src-min-noconflict");
    for (const name of fs.readdirSync(files, { recursive: true })) {
      if (!String(name).endsWith(".js") || name === "ace.js") continue;
      this.emitFile({
        type: "asset",
        fileName: `assets/ace-${version}/${name}.gz`,
        source: gzipSync(fs.readFileSync(path.join(files, String(name)))),
      });
    }
  },
});

const plugins = [
  vue(),
  VueI18nPlugin({
    include: [path.resolve(__dirname, "./src/i18n/**/*.json")],
  }),
  legacy({
    // defaults already drop IE support
    targets: ["defaults"],
  }),
  compression({ include: /\.js$/, deleteOriginalAssets: false }),
  aceFiles(),
];

const resolve = {
  alias: {
    // vue: "@vue/compat",
    "@/": `${path.resolve(__dirname, "src")}/`,
  },
};

// https://vitejs.dev/config/
export default defineConfig(({ command }) => {
  if (command === "serve") {
    return {
      plugins,
      resolve,
      server: {
        proxy: {
          "/api": "http://127.0.0.1:8080",
        },
      },
    };
  } else {
    // command === 'build'
    return {
      plugins,
      resolve,
      base: "",
      // The server writes a new one in each page, see http/policy.go.
      html: { cspNonce: "[{[ .Nonce ]}]" },
      build: {
        rollupOptions: {
          input: {
            index: path.resolve(__dirname, "./public/index.html"),
          },
          output: {
            manualChunks: (id) => {
              // bundle dayjs files in a single chunk
              // this avoids having small files for each locale
              if (id.includes("dayjs/")) {
                return "dayjs";
                // bundle i18n in a separate chunk
              } else if (id.includes("i18n/")) {
                return "i18n";
              }
            },
          },
        },
      },
      experimental: {
        renderBuiltUrl(filename, { hostType }) {
          if (hostType === "js") {
            return { runtime: `window.__prependStaticUrl("${filename}")` };
          } else if (hostType === "html") {
            return `[{[ .StaticURL ]}]/${filename}`;
          } else {
            return { relative: true };
          }
        },
      },
    };
  }
});
