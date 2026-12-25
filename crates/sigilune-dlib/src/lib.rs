//! signtool `/dlib` 用のダイジェスト署名 DLL。
//!
//! signtool（SignerSignEx3）は、ファイル形式ごとの署名データを自分で組み立て、
//! 署名すべきダイジェストだけをこの DLL の `AuthenticodeDigestSignEx` へ渡す。
//! ここで Certum クラウドの鍵に署名させ、署名者証明書と中間証明書を返す。
//!
//! # 契約（Microsoft Learn: PFN_AUTHENTICODE_DIGEST_SIGN_EX）
//! - `pSignedDigest->pbData` は `HeapAlloc(GetProcessHeap(), ...)` で確保する（解放は呼出し元）。
//! - `*ppSignerCert` は呼出し元が `CertFreeCertificateContext` で解放する。
//! - `hCertChainStore` は任意。渡されたら中間証明書を追加し、署名にチェーンを埋め込ませる。
//!
//! # メタデータ（`/dmdf <json>`、任意）
//! - 省略時: Sigilune のセッション（キャッシュ→なければ資格情報で1回ログイン）で署名する。
//!   環境変数 `SIGILUNE_NO_LOGIN=1`（`sigilune sign --no-login` が設定する）ではログインせず失敗する。
//! - `{"local_key_pem": "...", "local_cert": "..."}`: テスト専用。ローカル鍵で署名する。
//!
//! # DLL の寿命
//! signtool はファイルごとにこの DLL を `FreeLibrary` して読み込み直す。一方、クラウドとの通信に使う
//! reqwest の blocking クライアントは常駐スレッドを持ち、DLL が外れると消えたコードを実行して
//! signtool ごと落ちる（0xC0000005）。署名器を作る前に DLL をプロセス終了まで固定する。
//!
//! パニックは FFI 境界を越えさせず、E_FAIL として返す。失敗理由は signtool のコンソールへ出す。

#![cfg(windows)]

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use sigilune_core::cert::{Cert, intermediate_for};
use sigilune_core::session::{self, LoginPolicy};
use sigilune_core::signer::{DigestSigner, LocalKeySigner};
use std::io::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};
use windows_sys::Win32::Foundation::{
    E_FAIL, E_INVALIDARG, E_OUTOFMEMORY, HANDLE, NTE_BAD_ALGID, S_OK,
};
use windows_sys::Win32::Security::Cryptography::{
    CALG_SHA_256, CERT_CONTEXT, CERT_STORE_ADD_USE_EXISTING, CRYPT_INTEGER_BLOB,
    CertAddCertificateContextToStore, HCERTSTORE,
};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_PIN, GetModuleHandleExW,
};
use windows_sys::Win32::System::Memory::{GetProcessHeap, HeapAlloc};
use windows_sys::core::HRESULT;

/// dlib へのメタデータ。
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Metadata {
    local_key_pem: Option<std::path::PathBuf>,
    local_cert: Option<std::path::PathBuf>,
}

/// signtool は複数ファイルを1プロセスで署名するため、プロセス内で署名器を使い回す
/// （DLL を固定しているので、ファイルをまたいで残る）。
static SIGNER: Mutex<Option<Arc<dyn DigestSigner>>> = Mutex::new(None);

/// この DLL をプロセス終了まで読み込んだままにする（`FreeLibrary` されても外れない）。
fn pin_module() -> Result<()> {
    let mut module = std::ptr::null_mut();
    // SAFETY: この DLL 内の静的変数のアドレスから自分自身を指定する。出力先は有効なスタック変数。
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            (&raw const SIGNER).cast(),
            &mut module,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error())
            .context("keeping sigilune_dlib.dll loaded (GetModuleHandleExW)");
    }
    Ok(())
}

fn signer(meta: &Metadata) -> Result<Arc<dyn DigestSigner>> {
    // 中身は作り終えた署名器だけなので、前のファイルの処理がパニックしていても続けて使える。
    let mut guard = SIGNER.lock().unwrap_or_else(PoisonError::into_inner);
    // 長い署名の途中で失効が近づいたら、使い回さずに取り直す。
    if let Some(s) = guard.as_ref().filter(|s| s.is_usable()) {
        return Ok(s.clone());
    }
    // 通信スレッドを作る前に固定する。固定できなければ、落ちるおそれがあるので署名しない。
    pin_module()?;
    let s: Arc<dyn DigestSigner> = match (&meta.local_key_pem, &meta.local_cert) {
        (Some(k), Some(c)) => Arc::new(LocalKeySigner::from_files(k, c)?),
        (None, None) => Arc::new(session::acquire(LoginPolicy::from_env())?),
        _ => bail!("local_key_pem and local_cert must be given together"),
    };
    *guard = Some(s.clone());
    Ok(s)
}

unsafe fn parse_metadata(blob: *const CRYPT_INTEGER_BLOB) -> Result<Metadata> {
    if blob.is_null() || unsafe { (*blob).cbData } == 0 || unsafe { (*blob).pbData }.is_null() {
        return Ok(Metadata::default());
    }
    let bytes = unsafe { std::slice::from_raw_parts((*blob).pbData, (*blob).cbData as usize) };
    // signtool はファイル内容をそのまま渡す。UTF-8 BOM と末尾の NUL を許容する。
    let text = String::from_utf8_lossy(bytes);
    let text = text
        .trim_start_matches('\u{feff}')
        .trim_end_matches('\0')
        .trim();
    if text.is_empty() {
        return Ok(Metadata::default());
    }
    serde_json::from_str(text).context("the /dmdf metadata is not valid Sigilune JSON")
}

struct Failure(HRESULT, anyhow::Error);

unsafe fn sign_impl(
    metadata: *const CRYPT_INTEGER_BLOB,
    alg: u32,
    digest_ptr: *const u8,
    digest_len: u32,
    out: *mut CRYPT_INTEGER_BLOB,
    out_cert: *mut *const CERT_CONTEXT,
    chain_store: HCERTSTORE,
) -> std::result::Result<(), Failure> {
    if out.is_null() || out_cert.is_null() || digest_ptr.is_null() {
        return Err(Failure(
            E_INVALIDARG,
            anyhow::anyhow!("signtool passed a null pointer"),
        ));
    }
    // クラウドは SHA-256 の生ダイジェストにしか署名しない。
    if alg != CALG_SHA_256 || digest_len != 32 {
        return Err(Failure(
            NTE_BAD_ALGID,
            anyhow::anyhow!(
                "only SHA-256 is supported (use signtool /fd SHA256); got ALG_ID 0x{alg:X}, {digest_len} bytes"
            ),
        ));
    }
    let meta = unsafe { parse_metadata(metadata) }.map_err(|e| Failure(E_INVALIDARG, e))?;
    let mut digest = [0u8; 32];
    digest.copy_from_slice(unsafe { std::slice::from_raw_parts(digest_ptr, 32) });

    let s = signer(&meta).map_err(|e| Failure(E_FAIL, e))?;
    let leaf = Cert::from_der(s.certificate_der()).map_err(|e| Failure(E_FAIL, e))?;
    let signature = s.sign_sha256(&digest).map_err(|e| Failure(E_FAIL, e))?;

    // 中間証明書をチェーン用ストアへ追加する（見つからなければ signtool の通常のチェーン構築に任せる）。
    if !chain_store.is_null()
        && let Some(inter) = intermediate_for(&leaf)
    {
        let added = unsafe {
            CertAddCertificateContextToStore(
                chain_store,
                inter.as_ptr(),
                CERT_STORE_ADD_USE_EXISTING,
                std::ptr::null_mut(),
            )
        };
        // 署名自体は有効なので止めないが、チェーンが埋め込まれないおそれがあることは知らせる。
        if added == 0 {
            let e = std::io::Error::last_os_error();
            report(format_args!(
                "warning: could not add the intermediate CA certificate: {e}"
            ));
        }
    }

    // 署名は呼出し元が解放するプロセスヒープへ置く。
    let buf = unsafe { HeapAlloc(GetProcessHeap(), 0, signature.len()) } as *mut u8;
    if buf.is_null() {
        return Err(Failure(E_OUTOFMEMORY, anyhow::anyhow!("HeapAlloc failed")));
    }
    unsafe {
        std::ptr::copy_nonoverlapping(signature.as_ptr(), buf, signature.len());
        (*out).cbData = signature.len() as u32;
        (*out).pbData = buf;
        *out_cert = leaf.into_raw();
    }
    Ok(())
}

/// signtool のコンソールへ知らせる。`eprintln!` は書込みに失敗するとパニックし、有効な署名を失敗に変えたり
/// FFI 境界を越えたりするため、失敗は無視する。
fn report(message: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "sigilune-dlib: {message}");
}

unsafe fn guarded(f: impl FnOnce() -> std::result::Result<(), Failure>) -> HRESULT {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => S_OK,
        Ok(Err(Failure(hr, e))) => {
            report(format_args!("{e:#}"));
            hr
        }
        Err(_) => {
            report(format_args!("internal error (panic)"));
            E_FAIL
        }
    }
}

/// PFN_AUTHENTICODE_DIGEST_SIGN_EX。
///
/// # Safety
/// signtool（SignerSignEx3）から契約どおりの引数で呼ばれること。
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AuthenticodeDigestSignEx(
    metadata: *const CRYPT_INTEGER_BLOB,
    digest_alg: u32,
    digest: *const u8,
    digest_len: u32,
    signed_digest: *mut CRYPT_INTEGER_BLOB,
    signer_cert: *mut *const CERT_CONTEXT,
    chain_store: HCERTSTORE,
) -> HRESULT {
    unsafe {
        guarded(|| {
            sign_impl(
                metadata,
                digest_alg,
                digest,
                digest_len,
                signed_digest,
                signer_cert,
                chain_store,
            )
        })
    }
}

/// PFN_AUTHENTICODE_DIGEST_SIGN_EX_WITHFILEHANDLE。ファイルハンドルは使わない。
///
/// # Safety
/// 同上。
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AuthenticodeDigestSignExWithFileHandle(
    metadata: *const CRYPT_INTEGER_BLOB,
    digest_alg: u32,
    digest: *const u8,
    digest_len: u32,
    signed_digest: *mut CRYPT_INTEGER_BLOB,
    signer_cert: *mut *const CERT_CONTEXT,
    chain_store: HCERTSTORE,
    _file: HANDLE,
) -> HRESULT {
    unsafe {
        guarded(|| {
            sign_impl(
                metadata,
                digest_alg,
                digest,
                digest_len,
                signed_digest,
                signer_cert,
                chain_store,
            )
        })
    }
}
