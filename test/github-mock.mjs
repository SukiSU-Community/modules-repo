/**
 * github-mock.mjs
 *
 * 测试用 GitHub REST 路由 mock（不是 *.test.mjs，node --test 不会把它当测试文件）。
 * 用全局 Response 构造响应，因此 open-pr.mjs 走 fetchImpl 的分支可以直接注入。
 */

/**
 * @param {(req: {method:string, path:string, query:Record<string,string>, body:any, headers:Record<string,string>}) => Promise<{status?:number, json?:any}>|{status?:number, json?:any}} handler
 */
export function createGitHubMock(handler) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    let body;
    if (init.body) {
      try { body = JSON.parse(init.body); } catch { body = init.body; }
    }
    const rec = {
      method: init.method || 'GET',
      url: u.toString(),
      path: u.pathname,
      query: Object.fromEntries(u.searchParams),
      body,
      headers: init.headers || {},
    };
    calls.push(rec);
    const out = await handler(rec);
    return new Response(JSON.stringify(out?.json ?? {}), {
      status: out?.status ?? 200,
      headers: { 'content-type': 'application/json' },
    });
  };
  return { fetchImpl, calls };
}

/**
 * 能走完 openPullRequest 全流程的状态化路由。
 * @param {{branchExists?:boolean, prs?:any[], labelStatus?:number, existingTip?:string, nonFfOnce?:boolean, advancedTip?:string}} [opts]
 *   nonFfOnce=true 时，第一次 PATCH 分支 ref 返回 422 non-fast-forward，并把随后 GET ref
 *   返回的 tip 切到 advancedTip（模拟分支在创建后被并发推进）；第二次 PATCH 起正常 200。
 */
export function happyPathHandler(opts = {}) {
  const state = {
    branchExists: opts.branchExists ?? false,
    prs: opts.prs ?? [],
    labelStatus: opts.labelStatus ?? 200,
    patchCalls: 0,
    advanced: false,
  };
  return async (req) => {
    const { method, path, body } = req;

    if (method === 'GET' && /\/git\/ref\/heads\//.test(path)) {
      // 基线分支 main 始终存在（openPullRequest 未显式传 baseSha 时会查它的 tip）。
      if (path.endsWith('/git/ref/heads/main')) {
        return { status: 200, json: { object: { sha: 'main-tip' } } };
      }
      if (state.branchExists) {
        const sha = state.advanced
          ? (opts.advancedTip || 'tip-advanced')
          : (opts.existingTip || 'tip1');
        return { status: 200, json: { object: { sha } } };
      }
      return { status: 404, json: { message: 'Not Found' } };
    }
    if (method === 'POST' && /\/git\/refs$/.test(path)) {
      state.branchExists = true;
      return { status: 201, json: { ref: body.ref, object: { sha: body.sha } } };
    }
    if (method === 'GET' && /\/git\/commits\//.test(path)) {
      return { status: 200, json: { tree: { sha: 'treebase' } } };
    }
    if (method === 'POST' && /\/git\/blobs$/.test(path)) {
      return { status: 201, json: { sha: `blob-${String(body.content || '').length}` } };
    }
    if (method === 'POST' && /\/git\/trees$/.test(path)) {
      return { status: 201, json: { sha: 'tree1' } };
    }
    if (method === 'POST' && /\/git\/commits$/.test(path)) {
      return { status: 201, json: { sha: 'commit1' } };
    }
    if (method === 'PATCH' && /\/git\/refs\/heads\//.test(path)) {
      state.patchCalls += 1;
      if (opts.nonFfOnce && state.patchCalls === 1) {
        state.advanced = true;
        return { status: 422, json: { message: 'Update cannot be fast-forwarded' } };
      }
      return { status: 200, json: { object: { sha: body.sha } } };
    }
    if (method === 'GET' && /\/pulls$/.test(path)) {
      return { status: 200, json: state.prs };
    }
    if (method === 'POST' && /\/pulls$/.test(path)) {
      return { status: 201, json: { number: 7, html_url: 'https://github.com/o/r/pull/7', ...body } };
    }
    if (method === 'PATCH' && /\/pulls\/\d+$/.test(path)) {
      return { status: 200, json: { number: 8, html_url: 'https://github.com/o/r/pull/8', ...body } };
    }
    if (method === 'POST' && /\/issues\/\d+\/labels$/.test(path)) {
      return { status: state.labelStatus, json: [] };
    }
    return { status: 500, json: { message: `unmocked ${method} ${path}` } };
  };
}
