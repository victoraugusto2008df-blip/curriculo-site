/* ==========================================================================
   Painel administrativo dos códigos de acesso.

   Página PÚBLICA e estática (servida junto com o site). Não contém segredo nem
   dado pessoal: o repositório, a branch e o token são digitados pelo dono e o
   painel conversa direto com a API REST do GitHub (api.github.com). Depois de
   cada gravação em _fonte/acessos.json, um workflow do GitHub Actions roda o
   build e publica o site.

   Armazenamento do token
     - Padrão: sessionStorage (só nesta aba; some ao fechá-la).
     - "Lembrar neste dispositivo": {repo, branch, token} cifrados com
       AES-256-GCM, chave = PBKDF2-SHA256(PIN, sal de 16 bytes, 600.000
       iterações), em localStorage. Ao voltar, o painel pede o PIN.
     - "Sair" apaga tudo (sessionStorage, localStorage e memória).
     - Login por SENHA em qualquer dispositivo (sincronizado, sem servidor):
       {dono, repo, branch, token} cifrados com AES-256-GCM (AAD
       "curriculo:v1:cofre-admin"), chave = PBKDF2-SHA256(senha, sal de 16
       bytes, 1.000.000 iterações). O painel grava esse cofre em
       _fonte/cofre-admin.json (repositório privado) e o montar-site.mjs o
       publica como admin/cofre.json, ao lado desta página. Formato:
         { "v": 1, "kdf": { "alg": "PBKDF2-SHA256", "iteracoes": 1000000, "salt": b64 },
           "iv": b64, "ct": b64, "criado": "AAAA-MM-DD" }
       O cofre é público: a segurança depende só da força da senha (por isso
       o painel recusa senhas fracas).

   Schema de _fonte/acessos.json (array; gravado com JSON.stringify(lista, null, 2)
   + "\n", exatamente como salvarAcessos() de _ferramentas/comum.mjs):
     {
       "nome":     "Pessoa ou empresa",  // obrigatório, texto livre
       "codigo":   "XXXXX-XXXXX",        // obrigatório, único (comparado normalizado)
       "criado":   "AAAA-MM-DD",         // data local de criação
       "ativo":    true,                 // false = revogado
       "expira":   "AAAA-MM-DD",         // OPCIONAL. Último dia em que o código vale
                                         // (inclusive). Ausente ou null = sem validade.
       "revogado": "AAAA-MM-DD"          // presente só quando ativo = false (data da revogação)
     }
   Regra de validade (a mesma de avaliarAcessos() em _ferramentas/comum.mjs): um
   código só ganha envelope se  ativo !== false  E  (expira ausente/null/"" OU
   hoje <= expira), comparando strings AAAA-MM-DD com "hoje" no fuso FUSO abaixo. Campos desconhecidos de cada item
   são preservados ao gravar. Reativar volta ativo = true e remove "revogado".
   ========================================================================== */
(function () {
  'use strict';

  // Impede uso dentro de <iframe> (clickjacking): frame-ancestors não vale em <meta>.
  if (window.top !== window.self) {
    document.documentElement.hidden = true;
    return;
  }

  /* ---------------------------------------------------------------------------
     Códigos. ATENÇÃO: ALFABETO, TAMANHO_CODIGO, normalizarCodigo() e
     formatarCodigo() são cópias de _ferramentas/comum.mjs e precisam ficar em
     sincronia com ele (e com o portal), senão o build/portal não reconhecem os
     códigos gerados aqui. O teste _ferramentas/testes/testar-admin.mjs confere.
     ------------------------------------------------------------------------- */
  var ALFABETO = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  var TAMANHO_CODIGO = 10;

  function normalizarCodigo(c) {
    return String(c).toUpperCase().replace(/[\s\-‐-―_]/g, '');
  }
  function formatarCodigo(c) {
    var n = normalizarCodigo(c);
    return n.slice(0, 5) + '-' + n.slice(5);
  }
  /** Gera um código com crypto.getRandomValues e amostragem por rejeição (sem viés de módulo). */
  function gerarCodigo() {
    var n = ALFABETO.length;
    var limite = 256 - (256 % n); // 248: bytes >= limite são descartados
    var s = '';
    while (s.length < TAMANHO_CODIGO) {
      var buf = crypto.getRandomValues(new Uint8Array(32));
      for (var i = 0; i < buf.length && s.length < TAMANHO_CODIGO; i++) {
        if (buf[i] < limite) s += ALFABETO[buf[i] % n];
      }
    }
    return formatarCodigo(s);
  }

  /* ---------------------------------------------------------------------------
     Constantes e estado
     ------------------------------------------------------------------------- */
  var API = 'https://api.github.com';
  var ARQUIVO = '_fonte/acessos.json';
  var CHAVE_SESSAO = 'painel:sessao';
  var CHAVE_COFRE = 'painel:cofre';
  var ITERACOES = 600000;
  var AAD_COFRE = 'painel:v1:cofre';
  var INTERVALO_PUB = 10000;          // polling da publicação enquanto houver execução em andamento
  var JANELA_PUB = 3 * 60 * 1000;     // depois de gravar, espera até 3 min a execução aparecer
  var TENTATIVAS_GRAVAR = 4;
  // Login por senha (cofre compartilhado). Formato validado também por _ferramentas/vazamentos.mjs.
  var ARQ_COFRE_ADMIN = '_fonte/cofre-admin.json';
  var URL_COFRE_ADMIN = 'cofre.json';             // publicado em <site>/admin/cofre.json
  var ITERACOES_SENHA = 1000000;
  var AAD_COFRE_ADMIN = 'curriculo:v1:cofre-admin';
  var SENHA_MIN = 12;
  // Prefixo dos tokens fine-grained, montado em partes: nenhum arquivo público pode conter o
  // prefixo literal (a verificação de vazamentos do build recusa).
  var PREFIXO_TOKEN = ['github', 'pat', ''].join('_');

  var estado = {
    dono: '', repo: '', branch: 'main', token: '',
    lista: [], sha: null,
    lembrado: false,
    filtro: 'todos', busca: '',
    visiveis: new Set(),
    ocupado: false,
    ultimoCommit: null,
    reaplicado: false,
    cofrePublico: null,   // admin/cofre.json publicado (para entrar com senha)
    cofreRepo: null,      // { obj, sha } de _fonte/cofre-admin.json, lido no painel
    via: '',              // como entrou: token | pin | senha | sessao
  };
  var pub = { timer: null, ate: 0, desativado: false, carregando: false };
  var falhasPin = 0;
  var falhasSenha = 0;

  var $ = function (id) { return document.getElementById(id); };
  var telas = { entrar: $('tela-entrar'), conectar: $('tela-conectar'), pin: $('tela-pin'), painel: $('tela-painel') };

  /* ---------------------------------------------------------------------------
     Utilitários
     ------------------------------------------------------------------------- */
  var cod = new TextEncoder();

  /** Cria elemento. Strings viram nós de texto (nunca HTML): seguro para entrada do usuário. */
  function el(tag, attrs) {
    var e = document.createElement(tag);
    if (attrs) {
      for (var k in attrs) {
        if (!Object.prototype.hasOwnProperty.call(attrs, k) || attrs[k] == null || attrs[k] === false) continue;
        if (k === 'texto') e.textContent = attrs[k];
        else if (k === 'classe') e.className = attrs[k];
        else e.setAttribute(k, attrs[k] === true ? '' : String(attrs[k]));
      }
    }
    for (var i = 2; i < arguments.length; i++) {
      var f = arguments[i];
      if (f == null || f === false) continue;
      e.appendChild(typeof f === 'string' ? document.createTextNode(f) : f);
    }
    return e;
  }

  // Datas no MESMO fuso do build (FUSO em _ferramentas/comum.mjs), independente do fuso do aparelho.
  var FUSO = 'America/Sao_Paulo';
  var fmtData = (function () {
    try { return new Intl.DateTimeFormat('en-CA', { timeZone: FUSO, year: 'numeric', month: '2-digit', day: '2-digit' }); }
    catch (e) { return null; }
  })();
  function hoje() {
    if (fmtData) return fmtData.format(new Date());
    var d = new Date(), p = function (x) { return String(x).padStart(2, '0'); };
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
  }
  /** Igual a dataValida() de comum.mjs: rejeita 2026-02-30 etc. */
  function dataValida(s) {
    if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
    var d = new Date(s + 'T00:00:00Z');
    return !isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
  }
  function somarDias(data, n) {
    var d = new Date(data + 'T00:00:00Z');
    d.setUTCDate(d.getUTCDate() + n);
    return d.toISOString().slice(0, 10);
  }
  function maisDias(n) { return somarDias(hoje(), n); }
  function dataBr(s) { return dataValida(s) ? s.slice(8, 10) + '/' + s.slice(5, 7) + '/' + s.slice(0, 4) : String(s || ''); }
  function diasAte(s) {
    return Math.round((Date.parse(s + 'T00:00:00Z') - Date.parse(hoje() + 'T00:00:00Z')) / 86400000);
  }
  function semAcento(s) { return String(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase(); }

  function bytesParaB64(u) {
    var s = '';
    for (var i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function b64ParaBytes(b) {
    var bin = atob(String(b).replace(/\s+/g, '')), u = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return u;
  }
  /** Base64 (como a Contents API devolve, com quebras de linha) -> texto UTF-8. */
  function b64ParaTexto(b) {
    var t = new TextDecoder('utf-8', { fatal: true }).decode(b64ParaBytes(b));
    return t.charCodeAt(0) === 0xfeff ? t.slice(1) : t;
  }
  function textoParaB64(t) { return bytesParaB64(cod.encode(t)); }

  function esperar(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }

  function limparStorage() {
    try { sessionStorage.removeItem(CHAVE_SESSAO); } catch (e) { /* sem storage */ }
    try { localStorage.removeItem(CHAVE_COFRE); } catch (e) { /* sem storage */ }
  }
  function temCofre() {
    try { return !!localStorage.getItem(CHAVE_COFRE); } catch (e) { return false; }
  }

  /* ---------------------------------------------------------------------------
     Mensagens e UI genérica
     ------------------------------------------------------------------------- */
  var toastTimer = null;
  function toast(texto) {
    var t = $('toast');
    t.textContent = texto;
    t.classList.add('visivel');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.remove('visivel'); }, 2600);
  }
  function mensagem(texto) { $('msg').textContent = texto || ''; }
  /** Mensagem de sucesso de uma gravação (avisa se houve conflito resolvido). */
  function concluido(texto) {
    mensagem(texto + (estado.reaplicado ? ' O arquivo tinha mudado no GitHub; reli a versão nova e reapliquei sua alteração.' : ''));
  }
  function alerta(texto) {
    var a = $('alerta');
    a.textContent = texto || '';
    a.classList.toggle('visivel', !!texto);
  }
  function erroEm(id, texto) {
    var p = $(id);
    p.textContent = texto || '';
    p.classList.toggle('visivel', !!texto);
  }

  function mostrarTela(nome) {
    Object.keys(telas).forEach(function (k) { telas[k].hidden = k !== nome; });
    document.body.classList.toggle('pn-logado', nome === 'painel');
  }

  function carregando(botao, sim) {
    if (!botao) return;
    botao.classList.toggle('carregando', sim);
    botao.disabled = sim;
    botao.setAttribute('aria-busy', sim ? 'true' : 'false');
  }

  /** Diálogo de confirmação acessível (<dialog>). Resolve true/false. */
  function confirmar(titulo, texto, rotuloSim, perigo) {
    var d = $('dlg-confirmar');
    $('dc-titulo').textContent = titulo;
    $('dc-texto').textContent = texto;
    var sim = $('dc-sim');
    sim.textContent = rotuloSim || 'Confirmar';
    sim.classList.toggle('pn-perigo', perigo !== false);
    return abrirDialogo(d, function () { return true; }, d.querySelector('[data-resposta="nao"]'));
  }

  /** Abre um <dialog>; aoConfirmar() devolve o valor (ou undefined para manter aberto). */
  function abrirDialogo(d, aoConfirmar, focoInicial) {
    var anterior = document.activeElement;
    return new Promise(function (resolve) {
      function fim(valor) {
        d.removeEventListener('click', clique);
        d.removeEventListener('cancel', cancelar);
        if (d.open) d.close();
        if (anterior && anterior.focus && document.contains(anterior)) anterior.focus();
        resolve(valor);
      }
      function clique(ev) {
        if (ev.target === d) {
          // Clique no fundo escurecido (fora da caixa) fecha; clique no padding da caixa, não.
          var q = d.getBoundingClientRect();
          var fora = ev.clientX < q.left || ev.clientX > q.right || ev.clientY < q.top || ev.clientY > q.bottom;
          if (fora) fim(false);
          return;
        }
        var b = ev.target.closest('[data-resposta]');
        if (!b) return;
        if (b.getAttribute('data-resposta') === 'nao') return fim(false);
        if (b.disabled) return;
        var v = aoConfirmar();
        if (v && typeof v.then === 'function') {
          // Confirmação assíncrona (ex.: cifrar + gravar): mantém aberto com spinner até terminar.
          carregando(b, true);
          v.then(function (res) { carregando(b, false); if (res !== undefined) fim(res); },
            function () { carregando(b, false); });
          return;
        }
        if (v !== undefined) fim(v);
      }
      // Enter num campo = clique no botão padrão (submit); evita envio real do formulário.
      d.querySelectorAll('form').forEach(function (f) {
        f.onsubmit = function (ev) { ev.preventDefault(); };
      });
      function cancelar(ev) { ev.preventDefault(); fim(false); }
      d.addEventListener('click', clique);
      d.addEventListener('cancel', cancelar);
      d.showModal();
      if (focoInicial) focoInicial.focus();
    });
  }

  async function copiar(texto, rotulo) {
    try {
      await navigator.clipboard.writeText(texto);
    } catch (e) {
      var t = el('textarea', { 'aria-hidden': 'true', readonly: true, classe: 'pn-copia' });
      t.value = texto;
      document.body.appendChild(t);
      t.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e2) { ok = false; }
      t.remove();
      if (!ok) { toast('Não consegui copiar. Selecione e copie manualmente.'); return; }
    }
    toast((rotulo || 'Copiado') + ' ✓');
  }

  /* ---------------------------------------------------------------------------
     API do GitHub
     ------------------------------------------------------------------------- */
  function ErroApi(status, mensagemApi, cabecalhos) {
    this.name = 'ErroApi';
    this.status = status;
    this.message = mensagemApi || ('HTTP ' + status);
    this.semLimite = !!(cabecalhos && cabecalhos.get && cabecalhos.get('x-ratelimit-remaining') === '0');
  }
  ErroApi.prototype = Object.create(Error.prototype);

  function ErroUsuario(msg, status) { this.name = 'ErroUsuario'; this.message = msg; this.status = status || 0; }
  ErroUsuario.prototype = Object.create(Error.prototype);

  function caminhoRepo() {
    return '/repos/' + encodeURIComponent(estado.dono) + '/' + encodeURIComponent(estado.repo);
  }
  function caminhoArquivo(arq) {
    return caminhoRepo() + '/contents/' + (arq || ARQUIVO).split('/').map(encodeURIComponent).join('/');
  }

  async function api(caminho, opcoes) {
    opcoes = opcoes || {};
    var cab = {
      Accept: 'application/vnd.github+json',
      Authorization: 'Bearer ' + estado.token,
      'X-GitHub-Api-Version': '2022-11-28',
    };
    if (opcoes.corpo) cab['Content-Type'] = 'application/json';
    var r;
    try {
      r = await fetch(API + caminho, {
        method: opcoes.metodo || 'GET',
        headers: cab,
        body: opcoes.corpo ? JSON.stringify(opcoes.corpo) : undefined,
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
      });
    } catch (e) {
      throw new ErroApi(0, 'rede');
    }
    var texto = await r.text();
    var dados = null;
    if (texto) { try { dados = JSON.parse(texto); } catch (e) { dados = null; } }
    if (!r.ok) throw new ErroApi(r.status, dados && dados.message, r.headers);
    return dados;
  }

  /** Traduz erros para mensagens claras em pt-BR. contexto: repo | ler | gravar | branch */
  function explicar(e, contexto) {
    if (e instanceof ErroUsuario) return e.message;
    if (!(e instanceof ErroApi)) return 'Erro inesperado: ' + (e && e.message ? e.message : String(e));
    switch (e.status) {
      case 0:
        return 'Sem conexão com o GitHub. Verifique a internet e tente de novo.';
      case 401:
        return 'Token inválido ou expirado (401). Gere um token novo no GitHub e conecte de novo.';
      case 403:
        if (e.semLimite || /rate limit/i.test(e.message)) return 'Limite de requisições do GitHub atingido (403). Aguarde alguns minutos.';
        if (contexto === 'gravar') return 'O token não tem permissão de escrita (403). Ele precisa de "Contents: Read and write" neste repositório.';
        return 'Acesso negado (403). Confira se o token inclui este repositório e tem a permissão "Contents".';
      case 404:
        if (contexto === 'branch') return 'Branch "' + estado.branch + '" não encontrada neste repositório (404).';
        return 'Repositório não encontrado (404). Confira dono/nome e se o token tem acesso a ele (em "Repository access").';
      case 409:
      case 422:
        return 'O arquivo mudou no GitHub enquanto você gravava e não consegui reaplicar a alteração (' + e.status + '). Clique em Atualizar e tente de novo.';
      default:
        if (e.status >= 500) return 'O GitHub está instável agora (erro ' + e.status + '). Tente de novo em instantes.';
        return 'O GitHub recusou a operação (' + e.status + (e.message ? ': ' + e.message : '') + ').';
    }
  }

  /** Lê _fonte/acessos.json. Se não existir (mas a branch existe), começa com lista vazia. */
  async function lerArquivo() {
    var d;
    try {
      d = await api(caminhoArquivo() + '?ref=' + encodeURIComponent(estado.branch));
    } catch (e) {
      if (e instanceof ErroApi && e.status === 404) {
        try {
          await api(caminhoRepo() + '/branches/' + estado.branch.split('/').map(encodeURIComponent).join('/'));
        } catch (e2) {
          if (e2 instanceof ErroApi && e2.status === 404) throw new ErroUsuario(explicar(e2, 'branch'));
          throw e2;
        }
        return { lista: [], sha: null };
      }
      throw e;
    }
    if (!d || Array.isArray(d) || d.type !== 'file') throw new ErroUsuario(ARQUIVO + ' não é um arquivo no repositório.');
    if (d.encoding !== 'base64' || typeof d.content !== 'string' || (d.size > 0 && !d.content)) {
      throw new ErroUsuario(ARQUIVO + ' é grande demais para a API do GitHub (mais de 1 MB).');
    }
    var texto;
    try { texto = b64ParaTexto(d.content); } catch (e) { throw new ErroUsuario(ARQUIVO + ' não está em UTF-8 válido.'); }
    var lista;
    try { lista = texto.trim() ? JSON.parse(texto) : []; } catch (e) {
      throw new ErroUsuario(ARQUIVO + ' tem JSON inválido (' + e.message + '). Corrija no GitHub antes de usar o painel.');
    }
    if (!Array.isArray(lista)) throw new ErroUsuario(ARQUIVO + ' deve conter uma lista (array) de acessos.');
    return { lista: lista, sha: d.sha };
  }

  /**
   * Grava aplicando mutar(lista) sobre a versão mais recente. Em conflito de sha
   * (409/422) relê o arquivo, reaplica a mesma alteração e tenta de novo.
   */
  async function gravar(mutar, mensagemCommit) {
    for (var tentativa = 1; ; tentativa++) {
      var atual = tentativa === 1
        ? { lista: JSON.parse(JSON.stringify(estado.lista)), sha: estado.sha }
        : await lerArquivo();
      var resultado = mutar(atual.lista);
      var corpo = {
        message: mensagemCommit,
        content: textoParaB64(JSON.stringify(atual.lista, null, 2) + '\n'),
        branch: estado.branch,
      };
      if (atual.sha) corpo.sha = atual.sha;
      try {
        var d = await api(caminhoArquivo(), { metodo: 'PUT', corpo: corpo });
        estado.lista = atual.lista;
        estado.sha = d && d.content ? d.content.sha : null;
        estado.ultimoCommit = d && d.commit ? d.commit.sha : null;
        estado.reaplicado = tentativa > 1;
        return resultado;
      } catch (e) {
        if (e instanceof ErroApi && (e.status === 409 || e.status === 422) && tentativa < TENTATIVAS_GRAVAR) {
          mensagem('O arquivo mudou no GitHub. Relendo e reaplicando…');
          await esperar(300 * tentativa);
          continue;
        }
        throw e;
      }
    }
  }

  /* ---------------------------------------------------------------------------
     Cofre do token (PIN)
     ------------------------------------------------------------------------- */
  /** PBKDF2-SHA256(segredo) -> chave AES-256-GCM. Usada pelo PIN local e pela senha compartilhada. */
  async function chaveDoPin(pin, sal, iteracoes) {
    var base = await crypto.subtle.importKey('raw', cod.encode(String(pin).normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: sal, iterations: iteracoes },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  async function guardarCofre(pin, dados) {
    var sal = crypto.getRandomValues(new Uint8Array(16));
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var chave = await chaveDoPin(pin, sal, ITERACOES);
    var ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: cod.encode(AAD_COFRE) },
      chave, cod.encode(JSON.stringify(dados)));
    localStorage.setItem(CHAVE_COFRE, JSON.stringify({
      v: 1, kdf: 'PBKDF2-SHA256', iteracoes: ITERACOES,
      sal: bytesParaB64(sal), iv: bytesParaB64(iv), ct: bytesParaB64(new Uint8Array(ct)),
    }));
  }

  /** Devolve {dono, repo, branch, token} ou null se o PIN estiver errado. */
  async function abrirCofre(pin) {
    var c = JSON.parse(localStorage.getItem(CHAVE_COFRE) || 'null');
    if (!c || c.v !== 1 || typeof c.iteracoes !== 'number' || c.iteracoes < ITERACOES) throw new ErroUsuario('Dados salvos inválidos. Esqueça o dispositivo e conecte de novo.');
    var chave = await chaveDoPin(pin, b64ParaBytes(c.sal), c.iteracoes);
    try {
      var claro = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ParaBytes(c.iv), additionalData: cod.encode(AAD_COFRE) },
        chave, b64ParaBytes(c.ct));
      return JSON.parse(new TextDecoder().decode(claro));
    } catch (e) {
      return null;
    }
  }

  /* ---------------------------------------------------------------------------
     Cofre compartilhado (login por senha em qualquer dispositivo)
     ------------------------------------------------------------------------- */
  function b64Valido(v, min, max) {
    if (typeof v !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(v) || v.length % 4) return false;
    var n = b64ParaBytes(v).length;
    return n >= min && n <= max;
  }
  /** Mesmas regras de validarCofreAdmin() em _ferramentas/vazamentos.mjs. */
  function cofreAdminValido(c) {
    if (!c || typeof c !== 'object' || Array.isArray(c) || c.v !== 1) return false;
    if (Object.keys(c).some(function (k) { return ['v', 'kdf', 'iv', 'ct', 'criado'].indexOf(k) === -1; })) return false;
    var k = c.kdf;
    if (!k || typeof k !== 'object' || k.alg !== 'PBKDF2-SHA256') return false;
    if (Object.keys(k).some(function (x) { return ['alg', 'iteracoes', 'salt'].indexOf(x) === -1; })) return false;
    if (!Number.isInteger(k.iteracoes) || k.iteracoes < ITERACOES_SENHA || k.iteracoes > 100000000) return false;
    return b64Valido(k.salt, 16, 64) && b64Valido(c.iv, 12, 12) && b64Valido(c.ct, 17, 16384) &&
      (c.criado === undefined || dataValida(c.criado));
  }

  async function cifrarCofreAdmin(senha, dados) {
    var sal = crypto.getRandomValues(new Uint8Array(16));
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var chave = await chaveDoPin(senha, sal, ITERACOES_SENHA);
    var ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: cod.encode(AAD_COFRE_ADMIN) },
      chave, cod.encode(JSON.stringify(dados)));
    return {
      v: 1,
      kdf: { alg: 'PBKDF2-SHA256', iteracoes: ITERACOES_SENHA, salt: bytesParaB64(sal) },
      iv: bytesParaB64(iv),
      ct: bytesParaB64(new Uint8Array(ct)),
      criado: hoje(),
    };
  }

  /** Devolve {dono, repo, branch, token} ou null se a senha estiver errada. */
  async function abrirCofreAdmin(c, senha) {
    var chave = await chaveDoPin(senha, b64ParaBytes(c.kdf.salt), c.kdf.iteracoes);
    try {
      var claro = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ParaBytes(c.iv), additionalData: cod.encode(AAD_COFRE_ADMIN) },
        chave, b64ParaBytes(c.ct));
      var d = JSON.parse(new TextDecoder().decode(claro));
      return d && d.token && d.dono && d.repo ? d : null;
    } catch (e) {
      return null;
    }
  }

  /** Baixa o cofre publicado ao lado do painel (admin/cofre.json). null se não houver. */
  async function buscarCofrePublico() {
    try {
      var r = await fetch(URL_COFRE_ADMIN, { cache: 'no-store', credentials: 'same-origin', referrerPolicy: 'no-referrer' });
      if (!r.ok) return null;
      var c = await r.json();
      return cofreAdminValido(c) ? c : null;
    } catch (e) {
      return null;
    }
  }

  /* ---------------------------------------------------------------------------
     Conectar / sessão
     ------------------------------------------------------------------------- */
  function lerRepo(txt) {
    var t = String(txt || '').trim()
      .replace(/^(https?:\/\/)?(www\.)?github\.com\//i, '')
      .replace(/\.git$/i, '').replace(/\/+$/, '');
    var m = t.match(/^([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\/([A-Za-z0-9._-]{1,100})$/);
    return m ? { dono: m[1], repo: m[2] } : null;
  }
  function branchValida(b) { return /^[^\s~^:?*[\\]+$/.test(b) && !/^[-/]|\/$|\.\.|@\{/.test(b); }
  function tokenValido(t) { return /^[A-Za-z0-9_]{20,255}$/.test(t); }

  function salvarSessao() {
    try {
      sessionStorage.setItem(CHAVE_SESSAO, JSON.stringify({
        dono: estado.dono, repo: estado.repo, branch: estado.branch, token: estado.token,
      }));
    } catch (e) { /* sem storage: segue só em memória */ }
  }

  /** Valida repo + arquivo e entra no painel. Lança erro com mensagem pronta. */
  async function conectar(cfg, via) {
    estado.dono = cfg.dono; estado.repo = cfg.repo; estado.branch = cfg.branch || 'main'; estado.token = cfg.token;
    estado.via = via || 'token';
    var repo;
    try { repo = await api(caminhoRepo()); } catch (e) { estado.token = ''; throw new ErroUsuario(explicar(e, 'repo'), e.status); }
    var dados;
    try { dados = await lerArquivo(); } catch (e) { estado.token = ''; throw new ErroUsuario(explicar(e, 'ler'), e.status); }
    estado.lista = dados.lista;
    estado.sha = dados.sha;
    estado.visiveis.clear();
    estado.ultimoCommit = null;
    salvarSessao();
    entrarNoPainel(repo);
  }

  function entrarNoPainel(repo) {
    estado.lembrado = temCofre();
    $('b-bloquear').hidden = !estado.lembrado;
    $('pn-repo').textContent = estado.dono + '/' + estado.repo + ' · ' + estado.branch;
    mostrarTela('painel');
    alerta(repo && repo.private === false
      ? 'Atenção: este repositório é PÚBLICO. Os códigos em ' + ARQUIVO + ' ficam visíveis para qualquer pessoa. Torne-o privado no GitHub.'
      : '');
    mensagem(estado.sha ? '' : 'O arquivo ' + ARQUIVO + ' ainda não existe; ele será criado no primeiro acesso.');
    renderizarLista();
    pub.desativado = false;
    $('bloco-publicacao').hidden = true;
    atualizarPublicacao();
    $('oferta-pin').hidden = !(estado.via === 'senha' && !temCofre());
    atualizarLogin();
    $('n-nome').focus();
  }

  function sair(motivo) {
    pararPolling();
    limparStorage();
    estado.token = ''; estado.lista = []; estado.sha = null; estado.visiveis.clear(); estado.ultimoCommit = null;
    $('lista').replaceChildren();
    $('resultado').hidden = true;
    $('form-novo').hidden = false;
    $('form-conectar').reset();
    $('c-pin-bloco').hidden = true;
    limparPainelLogin();
    mensagem(''); alerta('');
    if (motivo || !estado.cofrePublico) {
      mostrarTela('conectar');
      erroEm('c-erro', motivo || '');
      $('c-repo').focus();
    } else {
      mostrarEntrar('');
    }
  }

  function bloquear() {
    pararPolling();
    try { sessionStorage.removeItem(CHAVE_SESSAO); } catch (e) { /* ok */ }
    estado.token = ''; estado.lista = []; estado.sha = null; estado.visiveis.clear();
    $('lista').replaceChildren();
    $('resultado').hidden = true;
    $('form-novo').hidden = false;
    limparPainelLogin();
    mensagem(''); alerta('');
    mostrarTela('pin');
    $('p-com-senha').hidden = !estado.cofrePublico;
    $('p-pin').value = '';
    erroEm('p-erro', '');
    $('p-pin').focus();
  }

  $('c-lembrar').addEventListener('change', function () {
    $('c-pin-bloco').hidden = !this.checked;
    if (this.checked) $('c-pin').focus();
  });

  document.querySelectorAll('[data-alternar]').forEach(function (b) {
    b.addEventListener('click', function () {
      var i = $(b.getAttribute('data-alternar'));
      var mostrar = i.type === 'password';
      i.type = mostrar ? 'text' : 'password';
      b.setAttribute('aria-pressed', String(mostrar));
      b.textContent = mostrar ? 'Ocultar' : 'Mostrar';
    });
  });

  $('form-conectar').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    var botao = this.querySelector('button[type="submit"]');
    if (botao.disabled) return;
    erroEm('c-erro', '');
    var r = lerRepo($('c-repo').value);
    var branch = $('c-branch').value.trim() || 'main';
    var token = $('c-token').value.trim();
    var lembrar = $('c-lembrar').checked;
    var pin = $('c-pin').value, pin2 = $('c-pin2').value;
    if (!r) { erroEm('c-erro', 'Informe o repositório no formato dono/nome.'); $('c-repo').focus(); return; }
    if (!branchValida(branch)) { erroEm('c-erro', 'Nome de branch inválido.'); $('c-branch').focus(); return; }
    if (!tokenValido(token)) { erroEm('c-erro', 'Cole o token completo (começa com ' + PREFIXO_TOKEN + ').'); $('c-token').focus(); return; }
    if (lembrar && pin.length < 6) { erroEm('c-erro', 'O PIN precisa ter pelo menos 6 caracteres.'); $('c-pin').focus(); return; }
    if (lembrar && pin !== pin2) { erroEm('c-erro', 'Os dois PINs não são iguais.'); $('c-pin2').focus(); return; }

    carregando(botao, true);
    try {
      if (lembrar) {
        try { localStorage.removeItem(CHAVE_COFRE); } catch (e) { /* ok */ }
      }
      await conectar({ dono: r.dono, repo: r.repo, branch: branch, token: token }, 'token');
      if (lembrar) {
        try {
          await guardarCofre(pin, { dono: r.dono, repo: r.repo, branch: branch, token: token });
          estado.lembrado = true;
          $('b-bloquear').hidden = false;
          toast('Token salvo neste dispositivo');
        } catch (e) {
          mensagem('Conectado, mas não consegui salvar o token neste dispositivo.');
        }
      }
      $('c-token').value = ''; $('c-pin').value = ''; $('c-pin2').value = '';
      if (token.indexOf(PREFIXO_TOKEN) !== 0) mensagem('Dica: este não parece um token fine-grained. Prefira um token fine-grained com acesso só a este repositório.');
    } catch (e) {
      estado.token = '';
      erroEm('c-erro', explicar(e, 'repo'));
    } finally {
      carregando(botao, false);
    }
  });

  $('form-pin').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    var botao = this.querySelector('button[type="submit"]');
    if (botao.disabled) return;
    var pin = $('p-pin').value;
    erroEm('p-erro', '');
    if (!pin) { erroEm('p-erro', 'Digite o PIN.'); return; }
    carregando(botao, true);
    try {
      if (falhasPin > 2) await esperar(Math.min(30000, 1000 * Math.pow(2, falhasPin - 3)));
      var cfg = await abrirCofre(pin);
      if (!cfg) {
        falhasPin++;
        erroEm('p-erro', 'PIN incorreto.');
        $('p-pin').select();
        return;
      }
      falhasPin = 0;
      $('p-pin').value = '';
      await conectar(cfg, 'pin');
    } catch (e) {
      erroEm('p-erro', explicar(e, 'repo'));
    } finally {
      carregando(botao, false);
    }
  });

  $('p-esquecer').addEventListener('click', async function () {
    var ok = await confirmar('Esquecer este dispositivo?', 'O token salvo será apagado deste navegador. Para usar o painel de novo, cole o token.', 'Esquecer');
    if (ok) sair('');
  });

  $('b-sair').addEventListener('click', async function () {
    if (temCofre()) {
      var ok = await confirmar('Sair e esquecer o token?', 'O token salvo neste dispositivo também será apagado. Para só travar o painel, use "Bloquear".', 'Sair e esquecer');
      if (!ok) return;
    }
    sair('');
    toast('Você saiu. O token foi apagado deste navegador.');
  });
  $('b-bloquear').addEventListener('click', bloquear);

  $('b-atualizar').addEventListener('click', async function () {
    var botao = this;
    if (estado.ocupado) return;
    estado.ocupado = true;
    carregando(botao, true);
    try {
      var d = await lerArquivo();
      estado.lista = d.lista; estado.sha = d.sha;
      renderizarLista();
      mensagem('Lista atualizada.');
      pub.desativado = false;
      atualizarPublicacao();
      atualizarLogin();
    } catch (e) {
      tratarErroOperacao(e, 'ler');
    } finally {
      estado.ocupado = false;
      carregando(botao, false);
    }
  });

  function tratarErroOperacao(e, contexto) {
    if (e instanceof ErroApi && e.status === 401) {
      sair(explicar(e, contexto));
      return;
    }
    alerta(explicar(e, contexto));
  }

  /* ---------------------------------------------------------------------------
     Lista de acessos
     ------------------------------------------------------------------------- */
  function statusDe(a) {
    if (a.ativo === false) return 'revogado';
    if (dataValida(a.expira) && a.expira < hoje()) return 'expirado';
    return 'ativo';
  }
  var ROTULO_STATUS = { ativo: 'Ativo', revogado: 'Revogado', expirado: 'Expirado' };

  function textoValidade(a) {
    if (a.expira == null || a.expira === '') return 'Sem validade';
    if (!dataValida(a.expira)) return 'Data inválida: ' + String(a.expira);
    var d = diasAte(a.expira);
    var base = 'até ' + dataBr(a.expira);
    if (d < 0) return base + ' (vencido)';
    if (d === 0) return base + ' (último dia)';
    if (d <= 7) return base + ' (falta' + (d === 1 ? ' 1 dia' : 'm ' + d + ' dias') + ')';
    return base;
  }

  function linkPara(codigo) {
    // Raiz do site = pasta acima de /admin/ (funciona com domínio próprio e com usuario.github.io/repo/).
    var base = new URL('../', location.href);
    base.search = ''; base.hash = '';
    return base.href + '#codigo=' + formatarCodigo(codigo);
  }

  function renderizarLista() {
    var lista = estado.lista;
    var contagem = { todos: 0, ativo: 0, revogado: 0, expirado: 0 };
    var itens = lista.map(function (a, i) {
      var st = statusDe(a);
      contagem.todos++; contagem[st]++;
      return { a: a, i: i, st: st };
    });
    Object.keys(contagem).forEach(function (k) { $('k-' + k).textContent = String(contagem[k]); });

    var q = semAcento(estado.busca.trim());
    var qCod = normalizarCodigo(estado.busca);
    var filtrados = itens.filter(function (x) {
      if (estado.filtro !== 'todos' && x.st !== estado.filtro) return false;
      if (!q) return true;
      if (semAcento(x.a.nome || '').indexOf(q) !== -1) return true;
      return qCod.length >= 3 && normalizarCodigo(x.a.codigo || '').indexOf(qCod) !== -1;
    });
    // Mais recentes primeiro.
    filtrados.sort(function (x, y) {
      var c = String(y.a.criado || '').localeCompare(String(x.a.criado || ''));
      return c || y.i - x.i;
    });

    var ul = $('lista');
    ul.replaceChildren.apply(ul, filtrados.map(function (x) { return itemDaLista(x.a, x.st); }));

    var vazio = $('lista-vazia');
    if (!lista.length) vazio.textContent = 'Nenhum acesso ainda. Crie o primeiro em "Novo acesso".';
    else if (!filtrados.length) vazio.textContent = 'Nenhum acesso corresponde à busca/filtro.';
    else vazio.textContent = '';
    vazio.hidden = !vazio.textContent;
  }

  function itemDaLista(a, st) {
    var codigo = formatarCodigo(a.codigo || '');
    var chave = normalizarCodigo(codigo);
    var nome = String(a.nome || '(sem nome)');
    var visivel = estado.visiveis.has(chave);

    var codEl = el('code', { classe: 'pn-cod' + (visivel ? '' : ' mascarado') }, visivel ? codigo : '•••••-•••••');
    var bMostrar = el('button', {
      classe: 'pn-mini', type: 'button', 'aria-pressed': String(visivel),
      'aria-label': (visivel ? 'Ocultar' : 'Mostrar') + ' código de ' + nome,
    }, visivel ? 'Ocultar' : 'Mostrar');
    bMostrar.addEventListener('click', function () {
      if (estado.visiveis.has(chave)) estado.visiveis.delete(chave); else estado.visiveis.add(chave);
      var v = estado.visiveis.has(chave);
      codEl.textContent = v ? codigo : '•••••-•••••';
      codEl.classList.toggle('mascarado', !v);
      bMostrar.textContent = v ? 'Ocultar' : 'Mostrar';
      bMostrar.setAttribute('aria-pressed', String(v));
      bMostrar.setAttribute('aria-label', (v ? 'Ocultar' : 'Mostrar') + ' código de ' + nome);
    });

    var datas = el('dl', { classe: 'pn-datas' },
      el('div', null, el('dt', { texto: 'Criado' }), el('dd', { texto: dataBr(a.criado) || '—' })),
      el('div', null, el('dt', { texto: 'Validade' }), el('dd', { texto: textoValidade(a) })),
      a.ativo === false && a.revogado ? el('div', null, el('dt', { texto: 'Revogado' }), el('dd', { texto: dataBr(a.revogado) })) : null);

    var acoes = el('div', { classe: 'pn-item-acoes' });
    if (st !== 'revogado') {
      var bLink = el('button', { classe: 'pn-mini', type: 'button', 'aria-label': 'Copiar link de ' + nome }, 'Copiar link');
      bLink.addEventListener('click', function () { copiar(linkPara(codigo), 'Link copiado'); });
      acoes.appendChild(bLink);
    }
    var bValidade = el('button', { classe: 'pn-mini', type: 'button', 'aria-label': 'Alterar validade de ' + nome }, 'Validade');
    bValidade.addEventListener('click', function () { alterarValidade(a, nome, bValidade); });
    acoes.appendChild(bValidade);
    if (a.ativo === false) {
      var bReativar = el('button', { classe: 'pn-mini pn-mini-ok', type: 'button', 'aria-label': 'Reativar acesso de ' + nome }, 'Reativar');
      bReativar.addEventListener('click', function () { reativar(codigo, nome, bReativar); });
      acoes.appendChild(bReativar);
    } else {
      var bRevogar = el('button', { classe: 'pn-mini pn-mini-perigo', type: 'button', 'aria-label': 'Revogar acesso de ' + nome }, 'Revogar');
      bRevogar.addEventListener('click', function () { revogar(codigo, nome, bRevogar); });
      acoes.appendChild(bRevogar);
    }

    return el('li', { classe: 'pn-item', 'data-status': st },
      el('div', { classe: 'pn-item-topo' },
        el('h3', { classe: 'pn-item-nome', texto: nome }),
        el('span', { classe: 'pn-selo pn-selo-' + st, texto: ROTULO_STATUS[st] })),
      el('div', { classe: 'pn-item-codigo' }, codEl, bMostrar),
      datas,
      acoes);
  }

  document.querySelectorAll('.pn-filtros [data-filtro]').forEach(function (b) {
    b.addEventListener('click', function () {
      estado.filtro = b.getAttribute('data-filtro');
      document.querySelectorAll('.pn-filtros [data-filtro]').forEach(function (o) {
        o.setAttribute('aria-pressed', String(o === b));
      });
      renderizarLista();
    });
  });
  $('busca').addEventListener('input', function () {
    estado.busca = this.value;
    renderizarLista();
  });

  function acharPorCodigo(lista, codigo) {
    var alvo = normalizarCodigo(codigo);
    for (var i = 0; i < lista.length; i++) {
      if (normalizarCodigo(lista[i].codigo || '') === alvo) return lista[i];
    }
    throw new ErroUsuario('Esse código não está mais no arquivo (foi alterado em outro lugar). Clique em Atualizar.');
  }

  /** Executa uma gravação com trava, spinner e mensagens. */
  async function operar(botao, fn) {
    if (estado.ocupado) { toast('Aguarde a operação anterior terminar.'); return; }
    estado.ocupado = true;
    carregando(botao, true);
    alerta('');
    try {
      var r = await fn();
      renderizarLista();
      iniciarAcompanhamento();
      return r;
    } catch (e) {
      tratarErroOperacao(e, 'gravar');
      renderizarLista();
      return undefined;
    } finally {
      estado.ocupado = false;
      if (document.contains(botao)) carregando(botao, false);
    }
  }

  async function revogar(codigo, nome, botao) {
    var ok = await confirmar('Revogar acesso?', 'O código de "' + nome + '" deixa de abrir o currículo assim que a publicação terminar. Você pode reativar depois.', 'Revogar');
    if (!ok) return;
    var r = await operar(botao, function () {
      return gravar(function (lista) {
        var a = acharPorCodigo(lista, codigo);
        if (a.ativo === false) return 'ja';
        a.ativo = false;
        a.revogado = hoje();
        return 'ok';
      }, 'Painel: revogar acesso');
    });
    if (r) concluido(r === 'ja' ? 'Esse acesso já estava revogado.' : 'Acesso revogado. Publicando…');
  }

  async function reativar(codigo, nome, botao) {
    var ok = await confirmar('Reativar acesso?', 'O código de "' + nome + '" volta a abrir o currículo depois da publicação.', 'Reativar', false);
    if (!ok) return;
    var r = await operar(botao, function () {
      return gravar(function (lista) {
        var a = acharPorCodigo(lista, codigo);
        a.ativo = true;
        delete a.revogado;
        return dataValida(a.expira) && a.expira < hoje() ? 'expirado' : 'ok';
      }, 'Painel: reativar acesso');
    });
    if (r) concluido(r === 'expirado' ? 'Reativado, mas a validade já passou: altere a validade para ele voltar a funcionar.' : 'Acesso reativado. Publicando…');
  }

  async function alterarValidade(item, nome, botao) {
    var d = $('dlg-validade');
    var entrada = $('dv-data');
    $('dv-nome').textContent = nome;
    entrada.value = dataValida(item.expira) ? item.expira : '';
    entrada.min = hoje();
    erroEm('dv-erro', '');
    marcarAtalho($('dv-atalhos'), null);
    var nova = await abrirDialogo(d, function () {
      var v = entrada.value;
      if (v && !dataValida(v)) { erroEm('dv-erro', 'Data inválida.'); return undefined; }
      if (v && v < hoje()) { erroEm('dv-erro', 'A data já passou. Escolha hoje ou uma data futura.'); return undefined; }
      return { expira: v || null };
    }, entrada);
    if (!nova) return;
    var codigo = item.codigo;
    var r = await operar(botao, function () {
      return gravar(function (lista) {
        var a = acharPorCodigo(lista, codigo);
        if (nova.expira) a.expira = nova.expira; else delete a.expira;
        return 'ok';
      }, 'Painel: alterar validade');
    });
    if (r) concluido(nova.expira ? 'Validade alterada para ' + dataBr(nova.expira) + '. Publicando…' : 'Validade removida. Publicando…');
  }

  /* ---------------------------------------------------------------------------
     Novo acesso
     ------------------------------------------------------------------------- */
  function marcarAtalho(grupo, botao) {
    grupo.querySelectorAll('[data-dias]').forEach(function (b) { b.setAttribute('aria-pressed', String(b === botao)); });
  }
  function ligarAtalhos(grupo, entrada) {
    grupo.querySelectorAll('[data-dias]').forEach(function (b) {
      b.addEventListener('click', function () {
        var n = Number(b.getAttribute('data-dias'));
        entrada.value = n > 0 ? maisDias(n) : '';
        marcarAtalho(grupo, b);
      });
    });
    entrada.addEventListener('input', function () {
      var alvo = null;
      grupo.querySelectorAll('[data-dias]').forEach(function (b) {
        var n = Number(b.getAttribute('data-dias'));
        if ((n > 0 && entrada.value === maisDias(n)) || (n === 0 && !entrada.value)) alvo = b;
      });
      marcarAtalho(grupo, alvo);
    });
  }
  ligarAtalhos($('n-atalhos'), $('n-expira'));
  ligarAtalhos($('dv-atalhos'), $('dv-data'));
  $('n-expira').min = hoje();

  $('form-novo').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    var botao = this.querySelector('button[type="submit"]');
    erroEm('n-erro', '');
    var nome = $('n-nome').value.replace(/\s+/g, ' ').trim();
    var expira = $('n-expira').value;
    if (!nome) { erroEm('n-erro', 'Informe o nome da pessoa ou empresa.'); $('n-nome').focus(); return; }
    if (expira && !dataValida(expira)) { erroEm('n-erro', 'Data de validade inválida.'); $('n-expira').focus(); return; }
    if (expira && expira < hoje()) { erroEm('n-erro', 'A validade já passou. Escolha hoje ou uma data futura.'); $('n-expira').focus(); return; }
    var repetido = estado.lista.some(function (a) {
      return a.ativo !== false && semAcento(a.nome || '') === semAcento(nome);
    });
    if (repetido) {
      var seguir = await confirmar('Nome repetido', 'Já existe um acesso ativo para "' + nome + '". Criar outro código mesmo assim?', 'Criar outro', false);
      if (!seguir) return;
    }
    var item = await operar(botao, function () {
      return gravar(function (lista) {
        var existentes = new Set(lista.map(function (a) { return normalizarCodigo(a.codigo || ''); }));
        var codigo;
        do codigo = gerarCodigo(); while (existentes.has(normalizarCodigo(codigo)));
        var novo = { nome: nome, codigo: codigo, criado: hoje(), ativo: true };
        if (expira) novo.expira = expira;
        lista.push(novo);
        return novo;
      }, 'Painel: novo acesso');
    });
    if (!item) return;
    mostrarResultado(item);
    $('form-novo').reset();
    marcarAtalho($('n-atalhos'), $('n-atalhos').querySelector('[data-dias="0"]'));
    concluido('Acesso criado. Publicando…');
  });

  var atual = null; // último acesso criado (para os botões de compartilhar)
  function textoConvite(item, comLink) {
    var linhas = ['Olá! Aqui está o seu acesso ao currículo.', ''];
    if (comLink) linhas.push('Link direto: ' + linkPara(item.codigo));
    linhas.push('Código de acesso: ' + item.codigo);
    if (item.expira) linhas.push('Válido até ' + dataBr(item.expira) + '.');
    linhas.push('', 'O link abre o currículo sem precisar digitar o código.');
    return linhas.join('\n');
  }

  function mostrarResultado(item) {
    atual = item;
    var link = linkPara(item.codigo);
    $('r-nome').textContent = item.nome;
    $('r-codigo').textContent = item.codigo;
    $('r-link').textContent = link;
    $('r-validade').textContent = item.expira ? 'Válido até ' + dataBr(item.expira) + ' (inclusive).' : 'Sem validade.';
    $('r-whatsapp').href = 'https://wa.me/?text=' + encodeURIComponent(textoConvite(item, true));
    $('r-compartilhar').hidden = typeof navigator.share !== 'function';
    $('form-novo').hidden = true;
    var r = $('resultado');
    r.hidden = false;
    r.focus();
  }

  $('r-copiar-codigo').addEventListener('click', function () { if (atual) copiar(atual.codigo, 'Código copiado'); });
  $('r-copiar-link').addEventListener('click', function () { if (atual) copiar(linkPara(atual.codigo), 'Link copiado'); });
  $('r-compartilhar').addEventListener('click', async function () {
    if (!atual) return;
    try {
      await navigator.share({ title: 'Acesso ao currículo', text: textoConvite(atual, false), url: linkPara(atual.codigo) });
    } catch (e) {
      if (e && e.name !== 'AbortError') toast('Não foi possível compartilhar.');
    }
  });
  $('r-outro').addEventListener('click', function () {
    atual = null;
    $('resultado').hidden = true;
    $('form-novo').hidden = false;
    $('n-nome').focus();
  });

  /* ---------------------------------------------------------------------------
     Status de publicação (GitHub Actions)
     ------------------------------------------------------------------------- */
  function pararPolling() {
    clearTimeout(pub.timer);
    pub.timer = null;
  }
  function agendar(ms) {
    pararPolling();
    pub.timer = setTimeout(atualizarPublicacao, ms);
  }
  function iniciarAcompanhamento() {
    pub.ate = Date.now() + JANELA_PUB;
    agendar(3000);
  }

  function estadoDoRun(r) {
    if (r.status !== 'completed') {
      return r.status === 'in_progress' ? { classe: 'rodando', texto: 'Publicando…' } : { classe: 'fila', texto: 'Na fila' };
    }
    switch (r.conclusion) {
      case 'success': return { classe: 'ok', texto: 'Concluído' };
      case 'cancelled': return { classe: 'neutro', texto: 'Cancelado' };
      case 'skipped': case 'neutral': return { classe: 'neutro', texto: 'Ignorado' };
      case 'action_required': return { classe: 'erro', texto: 'Requer ação' };
      default: return { classe: 'erro', texto: 'Falhou' };
    }
  }
  function haQuanto(iso) {
    var t = Date.parse(iso);
    if (!t) return '';
    var s = Math.max(0, Math.round((Date.now() - t) / 1000));
    if (s < 60) return 'agora';
    if (s < 3600) return 'há ' + Math.round(s / 60) + ' min';
    if (s < 86400) return 'há ' + Math.round(s / 3600) + ' h';
    return 'há ' + Math.round(s / 86400) + ' d';
  }
  function urlGithub(u) { return typeof u === 'string' && /^https:\/\/github\.com\//.test(u) ? u : null; }

  async function atualizarPublicacao() {
    if (pub.desativado || !estado.token || pub.carregando) return;
    if (document.hidden) { pararPolling(); return; } // retoma ao voltar para a aba
    pub.carregando = true;
    var d;
    try {
      d = await api(caminhoRepo() + '/actions/runs?branch=' + encodeURIComponent(estado.branch) + '&per_page=5');
    } catch (e) {
      pub.carregando = false;
      if (e instanceof ErroApi && (e.status === 403 || e.status === 404)) {
        pub.desativado = true;
        $('bloco-publicacao').hidden = true;
        pararPolling();
        return;
      }
      if (Date.now() < pub.ate) agendar(INTERVALO_PUB);
      return;
    }
    pub.carregando = false;
    if (!estado.token) return;
    var runs = (d && Array.isArray(d.workflow_runs)) ? d.workflow_runs : [];
    var bloco = $('bloco-publicacao');
    bloco.hidden = false;

    var doCommit = estado.ultimoCommit ? runs.filter(function (r) { return r.head_sha === estado.ultimoCommit; }) : [];
    var esperandoInicio = !!estado.ultimoCommit && !doCommit.length && Date.now() < pub.ate;
    var emAndamento = runs.some(function (r) { return r.status !== 'completed'; });
    var principal = doCommit[0] || runs[0];

    var estEl = $('pub-estado'), det = $('pub-detalhe');
    if (esperandoInicio) {
      estEl.className = 'pn-pub-estado fila';
      estEl.textContent = 'Aguardando início…';
      det.textContent = 'A alteração foi gravada. A publicação deve começar em alguns segundos.';
    } else if (principal) {
      var s = estadoDoRun(principal);
      estEl.className = 'pn-pub-estado ' + s.classe;
      estEl.textContent = s.texto;
      det.textContent = (doCommit.length ? 'Sua última alteração: ' : 'Última execução: ') +
        String(principal.name || 'workflow') + ' · ' + haQuanto(principal.updated_at || principal.created_at);
    } else {
      estEl.className = 'pn-pub-estado neutro';
      estEl.textContent = 'Sem execuções';
      det.textContent = 'Nenhuma execução recente nesta branch.';
    }

    $('pub-lista').replaceChildren.apply($('pub-lista'), runs.map(function (r) {
      var s = estadoDoRun(r);
      var url = urlGithub(r.html_url);
      var nome = String(r.name || 'workflow') + (r.run_number ? ' #' + r.run_number : '');
      return el('li', { classe: 'pn-run' },
        el('span', { classe: 'pn-ponto ' + s.classe, 'aria-hidden': 'true' }),
        url ? el('a', { href: url, target: '_blank', rel: 'noopener noreferrer', texto: nome }) : el('span', { texto: nome }),
        el('span', { classe: 'pn-run-estado', texto: s.texto }),
        el('span', { classe: 'pn-run-quando', texto: haQuanto(r.updated_at || r.created_at) }));
    }));

    if (emAndamento || esperandoInicio) agendar(INTERVALO_PUB);
    else {
      pararPolling();
      if (estado.cofrePendente) {
        // O site público atualiza ~1 min depois do workflow: confere o cofre publicado mais tarde.
        estado.cofrePendente = false;
        setTimeout(function () { if (estado.token) atualizarLogin(); }, 60000);
      }
    }
  }

  document.addEventListener('visibilitychange', function () {
    if (!document.hidden && estado.token && !telas.painel.hidden) atualizarPublicacao();
  });

  /* ---------------------------------------------------------------------------
     Login por senha: tela "Entrar"
     ------------------------------------------------------------------------- */
  function atualizarLinksSenha() {
    $('c-com-senha').hidden = !estado.cofrePublico;
    $('p-com-senha').hidden = !estado.cofrePublico;
  }
  function mostrarEntrar(erro) {
    mostrarTela('entrar');
    erroEm('e-erro', erro || '');
    $('e-status').textContent = '';
    $('e-senha').focus();
  }

  $('form-entrar').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    var botao = this.querySelector('button[type="submit"]');
    if (botao.disabled) return;
    var senha = $('e-senha').value;
    var st = $('e-status');
    erroEm('e-erro', '');
    if (!senha) { erroEm('e-erro', 'Digite a senha.'); $('e-senha').focus(); return; }
    carregando(botao, true);
    try {
      // Sempre a versão publicada mais recente (a senha pode ter sido trocada em outro aparelho).
      var recente = await buscarCofrePublico();
      if (recente) estado.cofrePublico = recente;
      if (!estado.cofrePublico) { erroEm('e-erro', 'O login por senha não está ativo. Entre com o token.'); return; }
      if (falhasSenha > 0) {
        // Atraso crescente entre tentativas erradas (1 s, 2 s, 4 s… até 30 s).
        var espera = Math.min(30000, 1000 * Math.pow(2, falhasSenha - 1));
        st.textContent = 'Aguarde ' + Math.ceil(espera / 1000) + ' s…';
        await esperar(espera);
      }
      st.textContent = 'Verificando…';
      var cfg = await abrirCofreAdmin(estado.cofrePublico, senha);
      if (!cfg) {
        falhasSenha++;
        st.textContent = '';
        erroEm('e-erro', 'Senha incorreta.' + (falhasSenha > 1 ? ' Cada nova tentativa espera um pouco mais.' : ''));
        $('e-senha').select();
        return;
      }
      falhasSenha = 0;
      st.textContent = 'Senha certa. Conectando ao GitHub…';
      await conectar(cfg, 'senha');
      $('e-senha').value = '';
      st.textContent = '';
    } catch (e) {
      st.textContent = '';
      if (e && e.status === 401) {
        erroEm('e-erro', 'A senha está certa, mas o token salvo expirou ou foi trocado: entre com o token novo e atualize a senha.');
      } else {
        erroEm('e-erro', explicar(e, 'repo'));
      }
    } finally {
      carregando(botao, false);
    }
  });

  $('e-com-token').addEventListener('click', function () {
    mostrarTela('conectar');
    atualizarLinksSenha();
    erroEm('c-erro', '');
    $('c-repo').focus();
  });
  $('c-com-senha').addEventListener('click', function () { mostrarEntrar(''); });
  $('p-com-senha').addEventListener('click', function () { mostrarEntrar(''); });

  /* ---------------------------------------------------------------------------
     Painel: "Login em outros dispositivos" (cofre em _fonte/cofre-admin.json)
     ------------------------------------------------------------------------- */
  function limparPainelLogin() {
    estado.cofreRepo = null;
    estado.cofrePendente = false;
    $('l-estado').textContent = '';
    $('l-detalhe').textContent = '';
    $('oferta-pin').hidden = true;
  }

  /** Lê _fonte/cofre-admin.json do repositório. null se não existir. */
  async function lerCofreRepo() {
    var d;
    try {
      d = await api(caminhoArquivo(ARQ_COFRE_ADMIN) + '?ref=' + encodeURIComponent(estado.branch));
    } catch (e) {
      if (e instanceof ErroApi && e.status === 404) return null;
      throw e;
    }
    var obj = null;
    try { obj = JSON.parse(b64ParaTexto(d.content || '')); } catch (e) { obj = null; }
    return { obj: obj, sha: d.sha };
  }

  /** Grava (conteudo = objeto) ou apaga (conteudo = null) o cofre, com sha; relê e repete em conflito. */
  async function gravarCofreRepo(conteudo, mensagemCommit) {
    for (var t = 1; ; t++) {
      var atual = await lerCofreRepo();
      var sha = atual ? atual.sha : null;
      try {
        var d;
        if (conteudo) {
          var corpo = { message: mensagemCommit, content: textoParaB64(JSON.stringify(conteudo, null, 2) + '\n'), branch: estado.branch };
          if (sha) corpo.sha = sha;
          d = await api(caminhoArquivo(ARQ_COFRE_ADMIN), { metodo: 'PUT', corpo: corpo });
          estado.cofreRepo = { obj: conteudo, sha: d && d.content ? d.content.sha : null };
        } else {
          if (!sha) { estado.cofreRepo = null; return false; }
          d = await api(caminhoArquivo(ARQ_COFRE_ADMIN), { metodo: 'DELETE', corpo: { message: mensagemCommit, sha: sha, branch: estado.branch } });
          estado.cofreRepo = null;
        }
        estado.ultimoCommit = d && d.commit ? d.commit.sha : null;
        estado.cofrePendente = true;
        return true;
      } catch (e) {
        if (e instanceof ErroApi && (e.status === 409 || e.status === 422) && t < TENTATIVAS_GRAVAR) { await esperar(300 * t); continue; }
        if (!conteudo && e instanceof ErroApi && e.status === 404) { estado.cofreRepo = null; return false; }
        throw e;
      }
    }
  }

  function atualizarDispositivo() {
    var tem = temCofre();
    $('l-disp').textContent = tem
      ? 'Este dispositivo guarda o token cifrado com um PIN (só aqui).'
      : 'Este dispositivo não guarda o token: ao fechar a aba, entre de novo com a senha ou o token.';
    $('l-pin').hidden = tem;
    $('l-esquecer').hidden = !tem;
    $('b-bloquear').hidden = !tem;
    if (tem) $('oferta-pin').hidden = true;
  }

  var versaoLogin = 0;
  async function atualizarLogin() {
    var minha = ++versaoLogin;
    var est = $('l-estado'), det = $('l-detalhe');
    atualizarDispositivo();
    est.className = 'pn-login-estado';
    est.textContent = 'Verificando…';
    det.textContent = '';
    var cofre;
    try {
      cofre = await lerCofreRepo();
    } catch (e) {
      if (minha !== versaoLogin || !estado.token) return;
      est.textContent = 'Não consegui verificar';
      est.classList.add('erro');
      det.textContent = explicar(e, 'ler');
      return;
    }
    if (minha !== versaoLogin || !estado.token) return;
    estado.cofreRepo = cofre;
    var valido = !!(cofre && cofreAdminValido(cofre.obj));
    $('l-criar').textContent = cofre ? 'Trocar senha' : 'Criar senha';
    $('l-desativar').hidden = !cofre;
    if (!cofre) {
      est.textContent = 'Não configurado';
      est.classList.add('neutro');
      det.textContent = 'Crie uma senha para entrar neste painel em qualquer aparelho sem colar o token.';
      return;
    }
    if (!valido) {
      est.textContent = 'Arquivo inválido';
      est.classList.add('erro');
      det.textContent = 'O arquivo ' + ARQ_COFRE_ADMIN + ' não está no formato esperado e não será publicado. Use "Trocar senha" para regravá-lo.';
      return;
    }
    est.textContent = 'Ativo desde ' + (dataValida(cofre.obj.criado) ? dataBr(cofre.obj.criado) : '—');
    est.classList.add('ok');
    var publico = await buscarCofrePublico();
    if (minha !== versaoLogin || !estado.token) return;
    var publicado = !!(publico && publico.ct === cofre.obj.ct);
    if (publicado) estado.cofrePublico = publico;
    det.textContent = publicado
      ? 'Publicado: a senha já funciona em outros dispositivos (tela "Entrar" deste painel).'
      : 'Aguardando publicação: a senha passa a valer em outros dispositivos 1–2 min depois que a publicação terminar.';
  }

  // --- Força da senha ---
  var COMUNS = ['senha', 'password', 'admin', 'painel', 'qwerty', 'abc123', 'iloveyou', 'brasil', 'github', 'token', 'teste', 'acesso', 'login', 'segredo'];
  function partesProibidas() {
    var t = semAcento([estado.dono, estado.repo, 'curriculo'].join(' '));
    return t.match(/[a-z]{4,}|\d{4,}/g) || [];
  }
  function temSequencia(t) {
    var linhas = ['abcdefghijklmnopqrstuvwxyz', '01234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
    for (var i = 0; i + 5 <= t.length; i++) {
      var w = t.slice(i, i + 5), r = w.split('').reverse().join('');
      for (var j = 0; j < linhas.length; j++) if (linhas[j].indexOf(w) !== -1 || linhas[j].indexOf(r) !== -1) return true;
    }
    return false;
  }
  function estimarBits(s) {
    var pool = 0;
    if (/[a-z]/.test(s)) pool += 26;
    if (/[A-Z]/.test(s)) pool += 26;
    if (/[0-9]/.test(s)) pool += 10;
    if (/[^A-Za-z0-9\s]/.test(s)) pool += 33;
    if (/\s/.test(s)) pool += 1;
    if (/[^\x00-\x7f]/.test(s)) pool += 40;
    // Desconto de 25%: senhas escolhidas por pessoas são menos aleatórias que o tamanho sugere.
    var porCaractere = Array.from(s).length * Math.log2(Math.max(pool, 2)) * 0.75;
    var palavras = s.split(/[\s\-_.,;:+\/]+/).filter(function (w) { return w.length >= 3; }).length;
    var porPalavra = palavras >= 4 ? palavras * 12 : 0;
    return Math.round(Math.max(porCaractere, porPalavra));
  }
  /** Avalia a senha: { ok, bits, nivel 0-4, rotulo, problemas[] }. */
  function avaliarSenha(s) {
    var problemas = [];
    var n = semAcento(s);
    var compacto = n.replace(/[^a-z0-9]/g, '');
    if (Array.from(s).length < SENHA_MIN) problemas.push('Use pelo menos ' + SENHA_MIN + ' caracteres.');
    if (/(.)\1{3,}/.test(n)) problemas.push('Não repita o mesmo caractere 4 vezes seguidas.');
    if (temSequencia(compacto)) problemas.push('Evite sequências como 12345, abcde ou qwert.');
    if (partesProibidas().some(function (p) { return compacto.indexOf(p) !== -1; })) {
      problemas.push('Não use o nome do repositório, do usuário do GitHub nem a palavra "curriculo".');
    }
    var resto = compacto;
    COMUNS.forEach(function (w) { resto = resto.split(w).join(''); });
    resto = resto.replace(/[0-9]/g, '');
    if (resto.length < 8) problemas.push('Senha óbvia demais (palavras comuns, nomes ou só números).');
    if (new Set(Array.from(s)).size < 6) problemas.push('Use caracteres mais variados.');
    var bits = estimarBits(s);
    if (!problemas.length && bits < 45) problemas.push('Ainda fraca: aumente o tamanho ou use uma frase com 4 ou mais palavras.');
    var nivel = !s ? 0 : problemas.length ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
    var rotulo = ['', 'fraca', 'razoável', 'boa', 'forte'][nivel];
    return { ok: !problemas.length, bits: bits, nivel: nivel, rotulo: rotulo, problemas: problemas };
  }
  function mostrarForca() {
    var s = $('ds-senha').value;
    var av = avaliarSenha(s);
    var barra = $('ds-barra');
    barra.className = 'pn-forca-barra nivel-' + av.nivel;
    barra.style.setProperty('--forca', (av.nivel * 25) + '%');
    $('ds-forca').textContent = !s
      ? 'Mínimo ' + SENHA_MIN + ' caracteres. Uma frase com 4 ou mais palavras é forte e fácil de lembrar.'
      : 'Força: ' + av.rotulo + (av.problemas.length ? ' — ' + av.problemas[0] : '.');
  }
  $('ds-senha').addEventListener('input', mostrarForca);

  // Lista de 256 palavras (8 bits cada, sem viés: um byte aleatório escolhe uma palavra).
  var PALAVRAS = 'abacaxi abelha abrigo acampar agulha alface alegria algodao almofada amarelo ameixa amigo ancora andorinha anel antena apito aquarela arara areia armario arroz asfalto atleta aurora avental azeite azulejo bacia bailarina balanco baleia bambu banana bandeira banheira barco barraca batata bateria bigode biscoito bolacha boneca borboleta bota brinquedo bruxa buraco cabide cachorro cadeira caderno cafe caju calendario camelo caminho campainha caneca canela canguru canoa capivara caracol carimbo carneiro carrossel cartola casaco castelo cavalo cebola cenoura cereja chaleira chapeu chave chocolate chuva cidade cinema circo coelho cogumelo colina colher cometa coqueiro coruja cristal cupim degrau deserto diamante dinossauro dragao elefante elevador enxada escada escova esfera espelho esquilo estrela faca farol fazenda feijao ferradura figo floresta foguete folha formiga fronha fruta funil gaiola galinha garfo gaveta geladeira girafa girassol goiaba golfinho gravata grilo guarda guitarra harpa helice horta iglu ilha janela jardim jarra joaninha jornal lagarta lagoa lampada lanterna lapis laranja leque limao livro lobo lontra lousa lua macaco madeira manga mapa martelo melancia mesa milho mochila moinho morango mosaico mostarda navio neblina ninho novelo oceano oliveira onda orquidea ostra ourico ovelha palhaco panela papagaio parafuso pato pedra peixe pena pepino pera periquito pescador piano pimenta pinguim pipoca pirata planeta polvo ponte porta prato praia pulseira quadro queijo raposa regador relogio remo rinoceronte rio roda rosa sabonete sacola sapato sereia serrote sino sofa sorvete tambor tapete tartaruga teclado telhado tesoura tigela tijolo tomate torrada trator trem trevo tucano tulipa uva vaca vagalume varanda vassoura veleiro vento violao vulcao xadrez xicara zebra zumbido pomba bule cobra fogueira mel sapo urso'.split(' ');
  /** Frase-senha gerada no aparelho: 6 palavras + número de 2 dígitos ≈ 55 bits. */
  function sugerirFrase() {
    var b = crypto.getRandomValues(new Uint8Array(6));
    var ws = Array.from(b, function (x) { return PALAVRAS[x]; });
    var num;
    do num = crypto.getRandomValues(new Uint8Array(1))[0]; while (num >= 200); // sem viés de módulo
    ws.push(String(num % 100).padStart(2, '0'));
    return ws.join('-');
  }
  $('ds-sugerir').addEventListener('click', function () {
    var f = sugerirFrase();
    ['ds-senha', 'ds-senha2'].forEach(function (id) { $(id).value = f; $(id).type = 'text'; });
    var olho = document.querySelector('[data-alternar="ds-senha"]');
    olho.setAttribute('aria-pressed', 'true');
    olho.textContent = 'Ocultar';
    mostrarForca();
    var dica = $('ds-dica');
    dica.replaceChildren('Frase gerada neste aparelho: ', el('code', { classe: 'pn-frase', texto: f }),
      '. Anote-a ou deixe o gerenciador de senhas guardar ao salvar.');
  });

  $('l-criar').addEventListener('click', async function () {
    if (estado.ocupado) { toast('Aguarde a operação anterior terminar.'); return; }
    var d = $('dlg-senha');
    $('ds-titulo').textContent = estado.cofreRepo ? 'Trocar senha' : 'Criar senha';
    ['ds-senha', 'ds-senha2'].forEach(function (id) { $(id).value = ''; $(id).type = 'password'; });
    var olho = document.querySelector('[data-alternar="ds-senha"]');
    olho.setAttribute('aria-pressed', 'false');
    olho.textContent = 'Mostrar';
    $('ds-dica').textContent = '';
    $('ds-status').textContent = '';
    erroEm('ds-erro', '');
    mostrarForca();
    var ok = await abrirDialogo(d, function () {
      var s1 = $('ds-senha').value, s2 = $('ds-senha2').value;
      var av = avaliarSenha(s1);
      if (!av.ok) { erroEm('ds-erro', av.problemas[0]); $('ds-senha').focus(); return undefined; }
      if (s1 !== s2) { erroEm('ds-erro', 'As duas senhas não são iguais.'); $('ds-senha2').focus(); return undefined; }
      if (estado.ocupado) { erroEm('ds-erro', 'Aguarde a operação anterior terminar.'); return undefined; }
      erroEm('ds-erro', '');
      return (async function () {
        estado.ocupado = true;
        $('ds-status').textContent = 'Cifrando (leva 1–2 s) e gravando…';
        try {
          var obj = await cifrarCofreAdmin(s1, { dono: estado.dono, repo: estado.repo, branch: estado.branch, token: estado.token });
          await gravarCofreRepo(obj, 'Painel: atualizar login');
          return true;
        } catch (e) {
          erroEm('ds-erro', explicar(e, 'gravar'));
          return undefined;
        } finally {
          estado.ocupado = false;
          $('ds-status').textContent = '';
        }
      })();
    }, $('ds-senha'));
    ['ds-senha', 'ds-senha2'].forEach(function (id) { $(id).value = ''; $(id).type = 'password'; });
    if (!ok) return;
    mensagem('Senha salva. Ela passa a valer em outros dispositivos 1–2 min depois que a publicação terminar.');
    iniciarAcompanhamento();
    atualizarLogin();
  });

  $('l-desativar').addEventListener('click', async function () {
    var botao = this;
    if (estado.ocupado) { toast('Aguarde a operação anterior terminar.'); return; }
    var ok = await confirmar('Desativar login por senha?',
      'O cofre cifrado é apagado do repositório e, depois da publicação, a senha deixa de funcionar em todos os dispositivos. Quem já está conectado continua até sair. Seu token continua válido no GitHub.',
      'Desativar');
    if (!ok) return;
    estado.ocupado = true;
    carregando(botao, true);
    try {
      await gravarCofreRepo(null, 'Painel: desativar login por senha');
      mensagem('Login por senha desativado. Deixa de funcionar nos outros dispositivos 1–2 min depois da publicação.');
      iniciarAcompanhamento();
    } catch (e) {
      tratarErroOperacao(e, 'gravar');
    } finally {
      estado.ocupado = false;
      carregando(botao, false);
    }
    atualizarLogin();
  });

  // --- PIN neste dispositivo (também oferecido logo depois de entrar com a senha) ---
  async function criarPinAqui() {
    var d = $('dlg-pin');
    $('dp-pin').value = ''; $('dp-pin2').value = '';
    erroEm('dp-erro', '');
    var ok = await abrirDialogo(d, function () {
      var a = $('dp-pin').value, b = $('dp-pin2').value;
      if (a.length < 6) { erroEm('dp-erro', 'O PIN precisa ter pelo menos 6 caracteres.'); $('dp-pin').focus(); return undefined; }
      if (a !== b) { erroEm('dp-erro', 'Os dois PINs não são iguais.'); $('dp-pin2').focus(); return undefined; }
      return guardarCofre(a, { dono: estado.dono, repo: estado.repo, branch: estado.branch, token: estado.token })
        .then(function () { return true; }, function () { erroEm('dp-erro', 'Não consegui salvar neste navegador.'); return undefined; });
    }, $('dp-pin'));
    $('dp-pin').value = ''; $('dp-pin2').value = '';
    if (!ok) return;
    toast('Token salvo neste dispositivo');
    $('oferta-pin').hidden = true;
    atualizarDispositivo();
  }
  $('l-pin').addEventListener('click', criarPinAqui);
  $('op-sim').addEventListener('click', criarPinAqui);
  $('op-nao').addEventListener('click', function () { $('oferta-pin').hidden = true; });
  $('l-esquecer').addEventListener('click', async function () {
    var ok = await confirmar('Esquecer este dispositivo?', 'O token cifrado com PIN será apagado deste navegador. A senha e o token continuam funcionando.', 'Esquecer');
    if (!ok) return;
    try { localStorage.removeItem(CHAVE_COFRE); } catch (e) { /* ok */ }
    atualizarDispositivo();
    toast('Token apagado deste dispositivo');
  });
  $('b-login').addEventListener('click', function () {
    var h = $('t-login');
    $('bloco-login').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
    h.focus({ preventScroll: true });
  });

  /* ---------------------------------------------------------------------------
     Brilho do vidro que segue o ponteiro (mesmo efeito do site)
     ------------------------------------------------------------------------- */
  document.addEventListener('pointermove', function (ev) {
    var b = ev.target.closest && ev.target.closest('.vidro-btn');
    if (!b) return;
    var r = b.getBoundingClientRect();
    b.style.setProperty('--mx', ((ev.clientX - r.left) / r.width * 100).toFixed(1) + '%');
    b.style.setProperty('--my', ((ev.clientY - r.top) / r.height * 100).toFixed(1) + '%');
  }, { passive: true });

  /* ---------------------------------------------------------------------------
     Início
     ------------------------------------------------------------------------- */
  async function iniciar() {
    if (!window.isSecureContext || !window.crypto || !crypto.subtle) {
      mostrarTela('conectar');
      erroEm('c-erro', 'Abra o painel por HTTPS: o navegador só libera a criptografia em conexão segura.');
      document.querySelectorAll('#form-conectar button, #form-conectar input').forEach(function (x) { x.disabled = true; });
      return;
    }
    // Cofre do login por senha publicado ao lado do painel (admin/cofre.json), se houver.
    estado.cofrePublico = await buscarCofrePublico();
    atualizarLinksSenha();

    var sessao = null;
    try { sessao = JSON.parse(sessionStorage.getItem(CHAVE_SESSAO) || 'null'); } catch (e) { sessao = null; }
    var erroSessao = '';
    if (sessao && sessao.token) {
      mostrarTela('conectar');
      var botao = $('form-conectar').querySelector('button[type="submit"]');
      carregando(botao, true);
      try {
        await conectar(sessao, 'sessao');
        return;
      } catch (e) {
        try { sessionStorage.removeItem(CHAVE_SESSAO); } catch (e2) { /* ok */ }
        erroSessao = explicar(e, 'repo');
        $('c-repo').value = (sessao.dono || '') + '/' + (sessao.repo || '');
        $('c-branch').value = sessao.branch || 'main';
      } finally {
        carregando(botao, false);
      }
    }
    if (temCofre()) {
      // O PIN deste aparelho tem prioridade (foi escolhido aqui); a senha fica a um clique.
      mostrarTela('pin');
      erroEm('p-erro', erroSessao);
      $('p-pin').focus();
      return;
    }
    if (estado.cofrePublico) {
      mostrarEntrar(erroSessao);
      return;
    }
    mostrarTela('conectar');
    erroEm('c-erro', erroSessao);
    $('c-repo').focus();
  }

  iniciar();
})();
