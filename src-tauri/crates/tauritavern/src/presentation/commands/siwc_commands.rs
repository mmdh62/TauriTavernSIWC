use std::sync::Arc;
use std::time::Duration;

use tauri::{AppHandle, State, WebviewWindow};
use tokio_util::sync::CancellationToken;
use tt_adapter_provider_http::LoopbackCallbackServer;
use tt_contracts::siwc::{SiwcClearResultDto, SiwcSessionStatusDto};

use crate::app::AppState;
use crate::presentation::commands::helpers::{log_command, map_command_error};
use crate::presentation::errors::CommandError;

const AUTH_CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);

#[tauri::command]
pub async fn siwc_get_status(
    app_state: State<'_, Arc<AppState>>,
) -> Result<SiwcSessionStatusDto, CommandError> {
    log_command("siwc_get_status");
    app_state
        .services
        .siwc_service
        .get_status()
        .await
        .map_err(map_command_error(
            "Failed to read ChatGPT Subscription status",
        ))
}

#[tauri::command]
pub async fn siwc_start_sign_in(
    locale: Option<String>,
    force_consent: Option<bool>,
    window: WebviewWindow,
    app_handle: AppHandle,
    app_state: State<'_, Arc<AppState>>,
) -> Result<SiwcSessionStatusDto, CommandError> {
    log_command("siwc_start_sign_in");
    if !super::access_consent::ask(
        &window,
        None,
        &consent_copy(locale.as_deref().unwrap_or("en")),
    )
    .await
    .map_err(map_command_error("Failed to confirm subscription access"))?
    {
        return Err(map_command_error("ChatGPT")(
            tt_domain::errors::DomainError::Cancelled("ChatGPT".into()),
        ));
    }
    let siwc_service = app_state.services.siwc_service.clone();

    let server = LoopbackCallbackServer::bind()
        .await
        .map_err(map_command_error("Failed to start SIWC loopback listener"))?;
    let redirect_uri = server.redirect_uri().to_string();

    let start = siwc_service
        .begin_sign_in(&redirect_uri, force_consent.unwrap_or(false))
        .await
        .map_err(map_command_error("Failed to prepare SIWC authorization"))?;
    let flow_id = start.flow_id;
    let cancel = start.cancel;

    let open_result = open_authorize_surface(
        &window,
        &app_handle,
        flow_id,
        &start.authorize_url,
        cancel.clone(),
    )
    .await;
    if let Err(error) = open_result {
        siwc_service.cancel_pending_sign_in(flow_id).await;
        return Err(map_command_error("Failed to open SIWC authorization page")(
            error,
        ));
    }

    let callback_result = server
        .wait_for_callback(start.expected_state, cancel.clone(), AUTH_CALLBACK_TIMEOUT)
        .await;

    dismiss_authorize_surface(&window, flow_id);

    let callback_params = match callback_result {
        Ok(params) => params,
        Err(error) => {
            siwc_service.cancel_pending_sign_in(flow_id).await;
            return Err(map_command_error("SIWC authorization did not complete")(
                error,
            ));
        }
    };

    siwc_service
        .complete_callback(flow_id, callback_params)
        .await
        .map_err(map_command_error("Failed to complete SIWC token exchange"))
}

#[tauri::command]
pub async fn siwc_sign_out(
    app_state: State<'_, Arc<AppState>>,
) -> Result<SiwcClearResultDto, CommandError> {
    log_command("siwc_sign_out");
    app_state
        .services
        .siwc_service
        .sign_out(false)
        .await
        .map_err(map_command_error(
            "Failed to sign out of ChatGPT Subscription",
        ))
}

#[cfg(target_os = "ios")]
async fn open_authorize_surface(
    window: &WebviewWindow,
    _app_handle: &AppHandle,
    flow_id: u64,
    authorize_url: &str,
    cancel: CancellationToken,
) -> Result<(), tt_domain::errors::DomainError> {
    crate::platform::ios_safari_auth::present_safari_auth(window, flow_id, authorize_url, cancel)
        .await
}

#[cfg(not(target_os = "ios"))]
async fn open_authorize_surface(
    _window: &WebviewWindow,
    app_handle: &AppHandle,
    _flow_id: u64,
    authorize_url: &str,
    _cancel: CancellationToken,
) -> Result<(), tt_domain::errors::DomainError> {
    use tauri_plugin_opener::OpenerExt;

    app_handle
        .opener()
        .open_url(authorize_url, None::<&str>)
        .map_err(|error| {
            tt_domain::errors::DomainError::InternalError(format!(
                "Failed to open system browser for SIWC authorization: {error}"
            ))
        })
}

#[cfg(target_os = "ios")]
fn dismiss_authorize_surface(window: &WebviewWindow, flow_id: u64) {
    crate::platform::ios_safari_auth::dismiss_safari_auth(window, flow_id);
}

#[cfg(not(target_os = "ios"))]
fn dismiss_authorize_surface(_window: &WebviewWindow, _flow_id: u64) {}

fn consent_copy(locale: &str) -> super::access_consent::ConsentCopy {
    let language = locale.split('-').next().unwrap_or(locale);
    let (confirm, cancel, warning) = match if language == "zh" { locale } else { language } {
        "zh-cn" | "zh-hans" | "zh" => (
            "同意并继续",
            "取消",
            "TauriTavernSIWC 会使用你的 ChatGPT 订阅，将对话、角色卡、世界书和附件发送给 OpenAI。是否同意在后台继续你的请求，并允许你信任的扩展使用订阅？本地日志可能包含对话。退出登录可撤销授权。",
        ),
        "zh-tw" | "zh-hk" | "zh-hant" => (
            "同意並繼續",
            "取消",
            "TauriTavernSIWC 會使用你的 ChatGPT 訂閱，將對話、角色卡、世界書和附件傳送給 OpenAI。是否同意在背景繼續你的請求，並允許你信任的擴充功能使用訂閱？本機記錄可能包含對話。登出可撤銷授權。",
        ),
        "ja" => (
            "同意して続行",
            "キャンセル",
            "TauriTavernSIWC は ChatGPT プランを使い、会話、キャラクターカード、世界設定、添付ファイルを OpenAI に送信します。処理のバックグラウンド継続と信頼する拡張機能によるプラン利用を許可しますか？端末のログに会話が残ることがあります。ログアウトで連携を解除できます。",
        ),
        "ko" => (
            "동의하고 계속",
            "취소",
            "TauriTavernSIWC는 ChatGPT 구독으로 대화, 캐릭터 카드, 세계관 정보와 첨부 파일을 OpenAI에 보냅니다. 백그라운드에서 요청을 계속 처리하고 신뢰하는 확장 기능이 구독을 사용하도록 허용할까요? 기기 로그에 대화가 남을 수 있습니다. 로그아웃하면 권한이 취소됩니다.",
        ),
        "de" => (
            "Zustimmen",
            "Abbrechen",
            "TauriTavernSIWC sendet Chats, Charakterkarten, Weltinfos und Anhänge über dein ChatGPT-Abo an OpenAI. Dürfen deine Anfragen im Hintergrund weiterlaufen und vertrauenswürdige Erweiterungen dein Abo nutzen? Lokale Protokolle können Chats enthalten. Abmelden widerruft den Zugriff.",
        ),
        "fr" => (
            "J’accepte",
            "Annuler",
            "TauriTavernSIWC envoie vos discussions, fiches, infos du monde et pièces jointes à OpenAI via votre abonnement ChatGPT. Autoriser la poursuite des requêtes en arrière-plan et l’usage de votre abonnement par les extensions de confiance ? Les journaux locaux peuvent contenir vos échanges. Déconnectez-vous pour révoquer l’accès.",
        ),
        "es" => (
            "Acepto",
            "Cancelar",
            "TauriTavernSIWC envía chats, fichas, información del mundo y adjuntos a OpenAI con tu plan de ChatGPT. ¿Permites continuar tus solicitudes en segundo plano y que las extensiones de confianza usen tu plan? Los registros locales pueden incluir chats. Cierra sesión para revocar el acceso.",
        ),
        "it" => (
            "Accetto",
            "Annulla",
            "TauriTavernSIWC invia chat, schede, informazioni sul mondo e allegati a OpenAI con il tuo piano ChatGPT. Autorizzi la prosecuzione delle richieste in background e l’uso del piano da parte delle estensioni fidate? I log locali possono contenere chat. Esci per revocare l’accesso.",
        ),
        "pt" => (
            "Aceito",
            "Cancelar",
            "O TauriTavernSIWC envia conversas, fichas, informações do mundo e anexos à OpenAI com o seu plano ChatGPT. Permite continuar pedidos em segundo plano e que extensões de confiança usem o plano? Os registos locais podem conter conversas. Termine a sessão para revogar o acesso.",
        ),
        "nl" => (
            "Akkoord",
            "Annuleren",
            "TauriTavernSIWC stuurt chats, personagekaarten, wereldinfo en bijlagen via je ChatGPT-abonnement naar OpenAI. Mogen je verzoeken op de achtergrond doorgaan en vertrouwde extensies je abonnement gebruiken? Lokale logboeken kunnen chats bevatten. Meld je af om toegang in te trekken.",
        ),
        "is" => (
            "Samþykkja",
            "Hætta við",
            "TauriTavernSIWC sendir samtöl, persónuspjöld, heimsupplýsingar og viðhengi til OpenAI með ChatGPT-áskriftinni þinni. Má halda beiðnum áfram í bakgrunni og leyfa traustum viðbótum að nota áskriftina? Staðbundnar skrár geta innihaldið samtöl. Skráðu þig út til að afturkalla aðgang.",
        ),
        "ru" => (
            "Согласен",
            "Отмена",
            "TauriTavernSIWC отправляет чаты, карточки, сведения о мире и вложения в OpenAI по вашей подписке ChatGPT. Разрешить продолжение запросов в фоне и доступ доверенных расширений к подписке? Локальные журналы могут содержать чаты. Выйдите, чтобы отозвать доступ.",
        ),
        "uk" => (
            "Погоджуюсь",
            "Скасувати",
            "TauriTavernSIWC надсилає чати, картки, відомості про світ і вкладення до OpenAI за вашою підпискою ChatGPT. Дозволити продовження запитів у фоні та використання підписки довіреними розширеннями? Місцеві журнали можуть містити чати. Вийдіть, щоб відкликати доступ.",
        ),
        "ar" => (
            "أوافق",
            "إلغاء",
            "يرسل TauriTavernSIWC المحادثات وبطاقات الشخصيات ومعلومات العالم والمرفقات إلى OpenAI باستخدام اشتراك ChatGPT. هل تسمح بمتابعة طلباتك في الخلفية واستخدام الإضافات الموثوقة لاشتراكك؟ قد تتضمن السجلات المحلية المحادثات. سجّل الخروج لإلغاء الوصول.",
        ),
        "th" => (
            "ยอมรับ",
            "ยกเลิก",
            "TauriTavernSIWC ส่งแชต การ์ดตัวละคร ข้อมูลโลกและไฟล์แนบไปยัง OpenAI ผ่านแผน ChatGPT ของคุณ อนุญาตให้ทำคำขอต่อในเบื้องหลังและให้ส่วนขยายที่เชื่อถือใช้แผนของคุณไหม บันทึกในเครื่องอาจมีแชต ออกจากระบบเพื่อเพิกถอนสิทธิ์",
        ),
        "vi" => (
            "Đồng ý",
            "Hủy",
            "TauriTavernSIWC gửi trò chuyện, thẻ nhân vật, thông tin thế giới và tệp đính kèm tới OpenAI qua gói ChatGPT của bạn. Cho phép tiếp tục yêu cầu dưới nền và cho tiện ích đáng tin dùng gói của bạn? Nhật ký cục bộ có thể chứa trò chuyện. Đăng xuất để thu hồi quyền.",
        ),
        _ => (
            "I agree",
            "Cancel",
            "TauriTavernSIWC sends chats, character cards, lore and attachments to OpenAI using your ChatGPT plan. Allow your requests to continue in the background and trusted extensions to use your plan? Local logs may contain conversations. Sign out to revoke access.",
        ),
    };
    super::access_consent::ConsentCopy {
        title: "TauriTavernSIWC · ChatGPT",
        subject_label: "",
        warning,
        http_warning: None,
        confirm,
        cancel,
    }
}
