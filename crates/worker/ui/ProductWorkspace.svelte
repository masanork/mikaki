<script lang="ts">
  import { onMount, setContext } from 'svelte';
  import { restoreActionFocus } from './action-focus.js';
  import ProductHeader from './ProductHeader.svelte';
  import OwnerPasskeys from './OwnerPasskeys.svelte';
  import OwnerEmail from './OwnerEmail.svelte';
  import OwnerNameSharing from './OwnerNameSharing.svelte';
  import { vaultContext, OWNER_VAULT_CONTEXT, type OwnerVaultContext } from './vault-context.js';
  import { OwnerVaultController, evaluateOwnerPrf } from './vault-owner-controller.ts';
  import {
    OwnerRecordStore,
    OWNER_NAME,
    type PreparedOwnerMutation,
  } from './vault-owner-record-store.ts';
  import type { OwnerLoginPrf } from './vault-login-prf.ts';
  import type { Locale } from './paraglide/runtime.js';
  import * as m from './paraglide/messages.js';
  import { nativeWorkspace, workspaceReady, workspaceVisible } from './native-workspace.ts';

  let { locale, takeLogin }: { locale: Locale; takeLogin?: () => OwnerLoginPrf | undefined } =
    $props();
  const shell = nativeWorkspace();
  const sourceReview = document.getElementById('app')?.dataset['workSourceReview'] === 'true';
  const preparationReview =
    document.getElementById('app')?.dataset['workPreparationReview'] === 'true';
  const context = vaultContext(),
    scope = context.current();
  let owner: OwnerVaultController | null = $state(null);
  let nameStore: OwnerRecordStore | null = null;
  setContext<OwnerVaultContext>(OWNER_VAULT_CONTEXT, {
    current: () => {
      if (!owner) throw new Error('owner_key_locked');
      return owner;
    },
    registerDraft: context.registerDraft,
    lock: context.lock,
  });
  let opened = $state(false),
    busy = $state(false),
    passkeysBusy = $state(false),
    wrapperUnconfirmed = $state(false),
    sharingUnconfirmed = $state(false),
    status = $state('');
  const editingBlocked = $derived(busy || wrapperUnconfirmed || sharingUnconfirmed);
  let name = $state(''),
    savedName = $state(''),
    profileRevision = $state(0);
  let pending = $state.raw<PreparedOwnerMutation | null>(null);
  const dirty = $derived(pending !== null || name !== savedName);
  const ja = $derived(locale === 'ja');

  async function loadName() {
    if (!nameStore) throw new Error('locked');
    const profile = await nameStore.read();
    const plaintext = profile.record ? await nameStore.readPlaintext(profile) : null;
    try {
      const value = plaintext
        ? new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(plaintext)
        : '';
      if (plaintext && (!value.length || value.length > 256)) throw new Error('invalid name');
      scope.assert();
      name = savedName = value;
      profileRevision = profile.revision;
    } finally {
      plaintext?.fill(0);
    }
  }

  function failure(error: unknown) {
    status =
      error instanceof DOMException && error.name === 'NotAllowedError'
        ? m.productPasskeyCancelled()
        : error instanceof Error && error.message === 'credential_not_wrapped'
          ? m.ownerVaultLoginAccessMissing()
          : error instanceof Error && error.message === 'prf_unsupported'
            ? m.vaultPrfUnsupported()
            : error instanceof Error && error.message === 'wrong_credential'
              ? m.vaultWrongCredential()
              : error instanceof Error &&
                  [
                    m.vaultUnsupported(),
                    m.vaultWrongCredential(),
                    m.vaultPrfUnsupported(),
                  ].includes(error.message)
                ? error.message
                : m.error();
  }

  async function unlock(loginPrf?: OwnerLoginPrf) {
    if (busy || opened) {
      loginPrf?.dispose();
      return;
    }
    const previousFocus = document.activeElement;
    busy = true;
    let initialPrf = loginPrf;
    const candidate = new OwnerVaultController(
      scope,
      location.origin,
      loginPrf
        ? async (credential, input, signal) => {
            const ticket = initialPrf;
            initialPrf = undefined;
            return (
              ticket?.consume(credential, input, signal) ??
              evaluateOwnerPrf(credential, input, signal)
            );
          }
        : evaluateOwnerPrf,
    );
    try {
      await scope.verify();
      await scope.ensure();
      scope.assert();
      await candidate.open(Boolean(loginPrf));
      owner = candidate;
      nameStore = new OwnerRecordStore(candidate, OWNER_NAME);
      await loadName();
      scope.assert();
      opened = true;
      status = m.productUnlocked();
    } catch (error) {
      owner?.dispose();
      candidate.dispose();
      owner = null;
      nameStore = null;
      opened = false;
      name = savedName = '';
      profileRevision = 0;
      if (!scope.signal.aborted) failure(error);
    } finally {
      loginPrf?.dispose();
      busy = false;
      if (!scope.signal.aborted)
        await restoreActionFocus(previousFocus, () =>
          document.getElementById(opened ? 'name' : 'unlock'),
        );
    }
  }

  async function save() {
    if (!opened || editingBlocked || !nameStore) return;
    if (!pending && (!name.trim() || name.length > 256)) {
      status = m.vaultInvalidName();
      return;
    }
    const previousFocus = document.activeElement;
    busy = true;
    try {
      if (!pending) {
        const bytes = new TextEncoder().encode(name);
        try {
          pending = await nameStore.prepare('PUT', profileRevision, bytes);
        } finally {
          bytes.fill(0);
        }
      }
      await nameStore.commit(pending);
      pending = null;
      await loadName();
      status = m.ownerWorkspaceSaved();
    } catch (error) {
      if (!scope.signal.aborted) failure(error);
    } finally {
      busy = false;
      if (!scope.signal.aborted)
        await restoreActionFocus(previousFocus, () =>
          document.getElementById(pending ? 'retry-write' : 'save'),
        );
    }
  }

  async function reload() {
    if (!nameStore || editingBlocked || (dirty && !confirm(m.productProfileDiscard()))) return;
    const previousFocus = document.activeElement;
    busy = true;
    try {
      await loadName();
      pending = null;
      status = m.productUnlocked();
    } catch (error) {
      if (!scope.signal.aborted) failure(error);
    } finally {
      busy = false;
      if (!scope.signal.aborted)
        await restoreActionFocus(previousFocus, () => document.getElementById('reload-profile'));
    }
  }

  async function remove() {
    if (!nameStore || editingBlocked || pending || !confirm(m.ownerWorkspaceDeleteConfirm()))
      return;
    const previousFocus = document.activeElement;
    busy = true;
    try {
      pending = await nameStore.prepare('DELETE', profileRevision);
      await nameStore.commit(pending);
      pending = null;
      await loadName();
      status = m.vaultDeleted();
    } catch (error) {
      if (!scope.signal.aborted) failure(error);
    } finally {
      busy = false;
      if (!scope.signal.aborted)
        await restoreActionFocus(previousFocus, () =>
          document.getElementById(pending ? 'retry-write' : 'name'),
        );
    }
  }

  async function retry() {
    if (!pending || !nameStore || editingBlocked) return;
    const previousFocus = document.activeElement;
    busy = true;
    try {
      await nameStore.commit(pending);
      pending = null;
      await loadName();
      status = m.ownerWorkspaceSaved();
    } catch (error) {
      if (!scope.signal.aborted) failure(error);
    } finally {
      busy = false;
      if (!scope.signal.aborted)
        await restoreActionFocus(previousFocus, () =>
          document.getElementById(pending ? 'retry-write' : 'save'),
        );
    }
  }

  onMount(() => {
    const loginPrf = takeLogin?.();
    void (async () => {
      try {
        await scope.verify();
        await scope.ensure();
        if (!scope.identity) throw new Error('unconfirmed');
        scope.assert();
        if (loginPrf) {
          if (loginPrf.supported) await unlock(loginPrf);
          else {
            loginPrf.dispose();
            status = loginPrf.provided
              ? m.ownerVaultOpenFailed()
              : m.ownerVaultLoginPrfUnsupported();
          }
        }
        scope.assert();
        workspaceReady();
      } catch {
        loginPrf?.dispose();
        scope.end('unconfirmed');
      }
    })();
    const unregisterDraft = context.registerDraft(() => dirty || (busy && !passkeysBusy));
    const unregisterResume = context.registerResume(async () => {
      if (owner) await owner.resume();
    });
    const clear = () => {
      owner?.dispose();
      owner = null;
      nameStore = null;
      opened = false;
      name = savedName = '';
      profileRevision = 0;
      pending = null;
      sharingUnconfirmed = false;
      wrapperUnconfirmed = false;
    };
    scope.signal.addEventListener('abort', clear, { once: true });
    const visibility = () => {
      if (!workspaceVisible()) owner?.suspend();
    };
    document.addEventListener('visibilitychange', visibility);
    window.addEventListener('mikaki-workspace-visibility', visibility);
    return () => {
      loginPrf?.dispose();
      clear();
      unregisterDraft();
      unregisterResume();
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener('mikaki-workspace-visibility', visibility);
    };
  });
</script>

<div class="vault-shell product-mvp">
  {#if !shell}<ProductHeader {locale} showOrigin onlock={context.lock} />{/if}
  <main id="product-main" class="product-main" tabindex="-1">
    {#if !shell}<div class="product-heading">
        <h1>mikaki</h1>
      </div>{/if}
    {#if sourceReview || preparationReview}
      <nav class="product-nav" aria-label={m.source_compose_title()}>
        {#if sourceReview}<a href={`/work/source-review?lang=${locale}`}>{m.source_title()}</a>{/if}
        {#if preparationReview}<a href={`/work/preparation-review?lang=${locale}`}>
            {m.preparation_title()}
          </a>{/if}
      </nav>
    {/if}
    {#if opened && owner}
      <div class="product-content">
        <section
          id="profile"
          class="product-card"
          aria-labelledby="profile-heading"
          aria-busy={busy}
        >
          <div class="product-section-top">
            <h2 id="profile-heading">{m.productProfile()}</h2>
            <span class="product-lock-state is-open">{m.productUnlocked()}</span>
          </div>
          <label for="name">{m.vaultName()}</label><input
            id="name"
            autocomplete="name"
            maxlength="256"
            disabled={editingBlocked || pending !== null}
            bind:value={name}
          />
          <div class="product-actions">
            <button
              id="save"
              type="button"
              class="product-primary"
              disabled={editingBlocked || pending !== null}
              onclick={save}
            >
              {m.vaultSave()}
            </button><button
              id="reload-profile"
              type="button"
              disabled={editingBlocked}
              onclick={reload}
            >
              {m.productProfileReload()}
            </button>
          </div>
          {#if dirty}<p class="product-draft-status">
              {pending ? m.productUnfinishedOperation() : m.productUnsavedChanges()}
            </p>{/if}
          <button
            id="delete"
            type="button"
            class="product-danger"
            disabled={editingBlocked || pending !== null || !savedName}
            onclick={remove}
          >
            {m.vaultDelete()}
          </button>
          {#if pending}<button
              id="retry-write"
              type="button"
              disabled={editingBlocked}
              onclick={retry}
            >
              {m.ownerVaultRetrySave()}
            </button>{/if}
          <p id="status" role="status" aria-live="polite">{status}</p>
          <OwnerNameSharing
            {owner}
            sourceRevision={profileRevision}
            disabled={busy || wrapperUnconfirmed}
            hasDrafts={() => dirty || (context.hasDrafts?.() ?? false)}
            onbusy={(value) => {
              passkeysBusy = value;
              busy = value;
            }}
            onunconfirmed={(value) => (sharingUnconfirmed = value)}
          />
        </section>
        <section class="product-card" aria-label={ja ? 'アカウント設定' : 'Account settings'}>
          <h2>{ja ? 'アカウント設定' : 'Account settings'}</h2>
          <OwnerEmail {locale} />
          <OwnerPasskeys
            {owner}
            disabled={busy || sharingUnconfirmed || dirty || (context.hasDrafts?.() ?? false)}
            hasDrafts={() => dirty || (context.hasDrafts?.() ?? false)}
            onbusy={(value) => {
              passkeysBusy = value;
              busy = value;
            }}
            onunconfirmed={(value) => (wrapperUnconfirmed = value)}
          />
        </section>
      </div>
    {:else}
      <section
        class="product-card mvp-empty"
        aria-labelledby="account-unlock-title"
        aria-busy={busy}
      >
        <h2 id="account-unlock-title">{ja ? 'アカウント設定' : 'Account settings'}</h2>
        <p>
          {ja
            ? '表示名（UserInfo）・パスキー・メールアドレスの管理にはロック解除が必要です。'
            : 'Unlock to manage your display name (UserInfo), passkeys, and email.'}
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
        <p id="status" role="status" aria-live="polite">{status}</p>
      </section>
    {/if}
  </main>
</div>
