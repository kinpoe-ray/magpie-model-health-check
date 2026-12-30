(() => {
  const refresh = document.getElementById('magpie-static-service-refresh');
  if (refresh) {
    window.stop();
    refresh.remove();
  }
  const status = document.getElementById('status');
  const fallback = document.getElementById('fallback');
  const serviceLink = (port) => `http://127.0.0.1:${port}/`;
  const showFallback = (url) => {
    status.textContent = '页面未能自动打开，请复制这个地址到本机浏览器。';
    const input = document.getElementById('service-url');
    input.value = url;
    input.onclick = () => input.select();
    document.getElementById('copy-service-url').onclick = async () => {
      try {
        await navigator.clipboard.writeText(url);
        status.textContent = '地址已复制。';
      } catch {
        input.focus(); input.select(); status.textContent = '地址已选中，请复制后打开。';
      }
    };
    fallback.hidden = false;
  };
  (async () => {
    const theme = await window.magpie?.ready;
    const options = (await window.magpie?.options?.get?.()) || {};
    const port = Number(options.port || 3489);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('本地服务端口无效。');
    let service = window.magpie?.service;
    const host = String(location.hostname || '').toLowerCase();
    const local = !host || host === 'localhost' || host.endsWith('.localhost') || host === '::1' || /^127\./.test(host);
    if (!service && !local) throw new Error('远程页面需要 Magpie 提供页面服务。');
    service ||= serviceLink(port);
    const url = new URL(service, location.href);
    url.searchParams.set('uiOrigin', url.origin);
    if (theme?.dark) url.searchParams.set('theme', 'dark');
    if (theme?.lang) url.searchParams.set('lang', theme.lang);
    const provider = window.magpie?.context?.provider;
    if (provider?.id) url.searchParams.set('provider', provider.id);
    window.magpie?.onAction?.((action) => {
      if (action?.provider?.id) {
        url.searchParams.set('provider', action.provider.id);
        location.replace(url.href);
      }
    });
    location.replace(url.href);
    setTimeout(() => showFallback(url.href), 7000);
  })().catch((error) => { status.textContent = `连接失败：${error.message || error}`; });
})();
