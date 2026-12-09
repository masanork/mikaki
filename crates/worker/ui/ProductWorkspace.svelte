<script lang="ts">
  import { onMount } from 'svelte';
  import ProductHeader from './ProductHeader.svelte';
  import OwnerPasskeys from './OwnerPasskeys.svelte';
  import OwnerEmail from './OwnerEmail.svelte';
  import { vaultContext } from './vault-context.js';
  import { OwnerVaultController, evaluateOwnerPrf } from './vault-owner-controller.ts';
  import type { OwnerLoginPrf } from './vault-login-prf.ts';
  import type { Locale } from './paraglide/runtime.js';
  import * as m from './paraglide/messages.js';
  import { nativeWorkspace, workspaceReady, workspaceVisible } from './native-workspace.ts';

  let { locale, takeLogin }: { locale: Locale; takeLogin?: () => OwnerLoginPrf | undefined } =
    $props();
  const shell = nativeWorkspace();
  const context = vaultContext(),
    scope = context.current();
  let owner: OwnerVaultController | null = $state(null);
  let busy = $state(false),
    status = $state('');
  let passkeysBusy = $state(false),
    unconfirmed = $state(false);
  const ja = $derived(locale === 'ja');
  async function unlock(ticket?: OwnerLoginPrf) {
    if (owner || busy) return;
    busy = true;
    const candidate = new OwnerVaultController(
      scope,
      location.origin,
      ticket
        ? async (credential, input, signal) => {
            const initial = ticket;
            ticket = undefined;
            return (
              initial?.consume(credential, input, signal) ??
              evaluateOwnerPrf(credential, input, signal)
            );
          }
        : evaluateOwnerPrf,
    );
    try {
      await scope.verify();
      await candidate.open(Boolean(ticket));
      scope.assert();
      owner = candidate;
      status = '';
    } catch (error) {
      candidate.dispose();
      if (!scope.signal.aborted)
        status =
          error instanceof DOMException && error.name === 'NotAllowedError'
            ? m.productPasskeyCancelled()
            : error instanceof Error && error.message === 'prf_unsupported'
              ? m.vaultPrfUnsupported()
              : error instanceof Error && error.message === 'credential_not_wrapped'
                ? m.ownerVaultLoginAccessMissing()
                : m.error();
    } finally {
      ticket?.dispose();
      busy = false;
    }
  }
  onMount(() => {
    const initial = takeLogin?.();
    // Consume any document-local PRF handoff before allowing the app to hide
    // this view. Subsequent tab switches retain the document and key lease.
    void (async () => {
      try {
        if (initial) await unlock(initial);
        else await scope.verify();
        scope.assert();
        workspaceReady();
      } catch {
        scope.end('unconfirmed');
      }
    })();
    const unregister = context.registerResume(async () => {
      if (owner) {
        await owner.resume();
      }
    });
    const visibility = () => {
      if (!workspaceVisible()) owner?.suspend();
    };
    document.addEventListener('visibilitychange', visibility);
    window.addEventListener('mikaki-workspace-visibility', visibility);
    return () => {
      unregister();
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener('mikaki-workspace-visibility', visibility);
      owner?.dispose();
    };
  });
</script>

<div class="vault-shell product-mvp">
  {#if !shell}<ProductHeader
      {locale}
      showOrigin
      onlock={context.lock}
      lockLabel={ja ? 'ロック' : 'Lock'}
    />{/if}
  <main id="product-main" class="product-main" tabindex="-1">
    {#if !shell}<div class="product-heading">
        <h1>mikaki</h1>
      </div>{/if}
    {#if owner}
      <section class="product-card" aria-label={ja ? 'アカウント設定' : 'Account settings'}>
        <h2>{ja ? 'アカウント設定' : 'Account settings'}</h2>
        <OwnerEmail {locale} />
        <OwnerPasskeys
          {owner}
          disabled={passkeysBusy}
          hasDrafts={() => context.hasDrafts?.() ?? false}
          onbusy={(value) => (passkeysBusy = value)}
          onunconfirmed={(value) => (unconfirmed = value)}
        />
      </section>
    {:else}
      <section
        class="product-card mvp-empty"
        aria-labelledby="account-unlock-title"
        aria-busy={busy}
      >
        <h2 id="account-unlock-title">{ja ? 'アカウント設定' : 'Account settings'}</h2>
        <p>
          {ja
            ? 'パスキーやメールアドレスの管理にはロック解除が必要です。'
            : 'Unlock to manage passkeys and email.'}
        </p>
        <button
          id="unlock"
          class="product-primary"
          type="button"
          disabled={busy}
          onclick={() => unlock()}
        >
          {m.vaultUnlock()}
        </button>
        <p role="status">{status}</p>
      </section>
    {/if}
  </main>
</div>
