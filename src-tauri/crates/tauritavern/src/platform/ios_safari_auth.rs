#![cfg(target_os = "ios")]

use std::cell::RefCell;

use block2::RcBlock;
use objc2::ffi::{OBJC_ASSOCIATION_RETAIN_NONATOMIC, objc_setAssociatedObject};
use objc2::rc::{Allocated, Retained};
use objc2::runtime::{AnyClass, AnyObject};
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send};
use objc2_foundation::{NSObject, NSObjectProtocol, NSString, NSURL};
use objc2_ui_kit::UIViewController;
use tauri::WebviewWindow;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tt_domain::errors::DomainError;

use crate::platform::ios_ui::resolve_presenting_view_controller;

#[link(name = "SafariServices", kind = "framework")]
unsafe extern "C" {}

struct SafariAuthDelegateIvars {
    flow_id: u64,
    cancel: RefCell<Option<CancellationToken>>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = SafariAuthDelegateIvars]
    struct SafariAuthDelegate;

    impl SafariAuthDelegate {
        #[unsafe(method_id(init))]
        fn init(this: Allocated<Self>) -> Retained<Self> {
            let this = this.set_ivars(SafariAuthDelegateIvars {
                flow_id: 0,
                cancel: RefCell::new(None),
            });
            unsafe { msg_send![super(this), init] }
        }

        #[unsafe(method(safariViewControllerDidFinish:))]
        fn safari_view_controller_did_finish(&self, _controller: &AnyObject) {
            let flow_id = self.ivars().flow_id;
            ACTIVE_SAFARI_VC.with(|slot| {
                let mut guard = slot.borrow_mut();
                if guard.as_ref().is_some_and(|(id, _)| *id == flow_id) {
                    *guard = None;
                }
            });
            if let Some(cancel) = self.ivars().cancel.borrow_mut().take() {
                cancel.cancel();
            }
        }
    }

    unsafe impl NSObjectProtocol for SafariAuthDelegate {}
);

impl SafariAuthDelegate {
    fn new(mtm: MainThreadMarker, flow_id: u64, cancel: CancellationToken) -> Retained<Self> {
        let this = Self::alloc(mtm);
        let this = this.set_ivars(SafariAuthDelegateIvars {
            flow_id,
            cancel: RefCell::new(Some(cancel)),
        });
        unsafe { msg_send![super(this), init] }
    }
}

static SAFARI_AUTH_DELEGATE_KEY: u8 = 0;

thread_local! {
    static ACTIVE_SAFARI_VC: RefCell<Option<(u64, Retained<UIViewController>)>> = const { RefCell::new(None) };
}

unsafe fn retain_delegate(controller: &UIViewController, delegate: &SafariAuthDelegate) {
    unsafe {
        objc_setAssociatedObject(
            controller as *const _ as *mut AnyObject,
            (&SAFARI_AUTH_DELEGATE_KEY as *const u8).cast(),
            delegate as *const _ as *mut AnyObject,
            OBJC_ASSOCIATION_RETAIN_NONATOMIC,
        );
    }
}

/// Presents `SFSafariViewController` using Apple's default modal style so TauriTavern
/// stays in the foreground while awaiting its local `127.0.0.1` OAuth loopback callback.
/// Resolves only after UIKit invokes the presentation completion handler and confirms
/// the controller is actively presented.
pub async fn present_safari_auth(
    window: &WebviewWindow,
    flow_id: u64,
    url: &str,
    cancel: CancellationToken,
) -> Result<(), DomainError> {
    let url_string = url.to_string();
    let (sender, receiver) = oneshot::channel::<Result<(), String>>();

    window
        .run_on_main_thread(move || {
            let sender_cell = RefCell::new(Some(sender));
            let fail = |msg: String| {
                if let Some(tx) = sender_cell.borrow_mut().take() {
                    let _ = tx.send(Err(msg));
                }
            };

            let Some(mtm) = MainThreadMarker::new() else {
                fail("SFSafariViewController must be presented on the main thread".to_string());
                return;
            };

            if cancel.is_cancelled() {
                fail("Sign in with ChatGPT was cancelled before Safari presentation".to_string());
                return;
            }

            // Dismiss any stale SFSafariViewController from a prior attempt.
            ACTIVE_SAFARI_VC.with(|slot| {
                if let Some((_, prev)) = slot.borrow_mut().take()
                    && prev.presentingViewController().is_some()
                {
                    prev.dismissViewControllerAnimated_completion(false, None);
                }
            });

            let presenting = match resolve_presenting_view_controller() {
                Ok(vc) => vc,
                Err(error) => {
                    fail(error.to_string());
                    return;
                }
            };

            let Some(safari_class) = AnyClass::get(c"SFSafariViewController") else {
                fail("SFSafariViewController class is unavailable in SafariServices".to_string());
                return;
            };

            let ns_url_str = NSString::from_str(&url_string);
            let Some(ns_url) = NSURL::URLWithString(&ns_url_str) else {
                fail("Failed to construct NSURL for SIWC authorization".to_string());
                return;
            };

            let safari_vc: Option<Retained<UIViewController>> = unsafe {
                let allocated: Allocated<UIViewController> = msg_send![safari_class, alloc];
                msg_send![allocated, initWithURL: &*ns_url]
            };
            let Some(safari_vc) = safari_vc else {
                fail("SFSafariViewController initWithURL: returned nil".to_string());
                return;
            };

            let cancel_for_completion = cancel.clone();
            let delegate = SafariAuthDelegate::new(mtm, flow_id, cancel);
            unsafe {
                let _: () = msg_send![&*safari_vc, setDelegate: &*delegate];
                retain_delegate(&safari_vc, &delegate);
            }

            let completion_sender = RefCell::new(sender_cell.borrow_mut().take());
            let safari_for_check = safari_vc.clone();
            let completion_block: RcBlock<dyn Fn()> = RcBlock::new(move || {
                let Some(tx) = completion_sender.borrow_mut().take() else {
                    return;
                };
                if cancel_for_completion.is_cancelled() {
                    ACTIVE_SAFARI_VC.with(|slot| {
                        let mut guard = slot.borrow_mut();
                        if guard.as_ref().is_some_and(|(id, _)| *id == flow_id) {
                            *guard = None;
                        }
                    });
                    if safari_for_check.presentingViewController().is_some() {
                        safari_for_check.dismissViewControllerAnimated_completion(false, None);
                    }
                    let _ = tx.send(Err(
                        "Sign in with ChatGPT was cancelled during Safari presentation".to_string(),
                    ));
                } else if safari_for_check.presentingViewController().is_some() {
                    let _ = tx.send(Ok(()));
                } else {
                    ACTIVE_SAFARI_VC.with(|slot| {
                        let mut guard = slot.borrow_mut();
                        if guard.as_ref().is_some_and(|(id, _)| *id == flow_id) {
                            *guard = None;
                        }
                    });
                    let _ = tx.send(Err(
                        "UIKit did not present SFSafariViewController".to_string()
                    ));
                }
            });

            ACTIVE_SAFARI_VC.with(|slot| {
                *slot.borrow_mut() = Some((flow_id, safari_vc.clone()));
            });

            presenting.presentViewController_animated_completion(
                &safari_vc,
                true,
                Some(&completion_block),
            );
        })
        .map_err(|error| DomainError::InternalError(error.to_string()))?;

    match tokio::time::timeout(std::time::Duration::from_secs(10), receiver).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(message))) => Err(DomainError::InternalError(message)),
        Ok(Err(_)) => Err(DomainError::InternalError(
            "Failed to receive SFSafariViewController presentation result".to_string(),
        )),
        Err(_) => {
            dismiss_safari_auth(window, flow_id);
            Err(DomainError::InternalError(
                "Timed out waiting for UIKit to present SFSafariViewController".to_string(),
            ))
        }
    }
}

/// Dismisses the active `SFSafariViewController` ONLY if it matches `flow_id`.
pub fn dismiss_safari_auth(window: &WebviewWindow, flow_id: u64) {
    let _ = window.run_on_main_thread(move || {
        ACTIVE_SAFARI_VC.with(|slot| {
            let mut guard = slot.borrow_mut();
            if guard.as_ref().is_some_and(|(id, _)| *id == flow_id)
                && let Some((_, vc)) = guard.take()
                && vc.presentingViewController().is_some()
            {
                vc.dismissViewControllerAnimated_completion(true, None);
            }
        });
    });
}
