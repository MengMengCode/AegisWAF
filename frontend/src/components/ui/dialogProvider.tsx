import React, { createContext, useContext, useMemo, useRef, useState } from 'react';
import { Button } from './button';

type ConfirmOptions = {
  title: string;
  message?: string;
  confirmText?: string;
  cancelText?: string;
  danger?: boolean;
};

type AlertOptions = {
  title: string;
  message: string;
  okText?: string;
};

type DialogState =
  | {
      kind: 'confirm';
      options: Required<Pick<ConfirmOptions, 'title'>> &
        Omit<ConfirmOptions, 'title'> & {
          confirmText: string;
          cancelText: string;
          danger: boolean;
        };
    }
  | {
      kind: 'alert';
      options: Required<Pick<AlertOptions, 'title' | 'message'>> &
        Omit<AlertOptions, 'title' | 'message'> & {
          okText: string;
        };
    };

type DialogContextValue = {
  confirm: (options: ConfirmOptions) => Promise<boolean>;
  alert: (options: AlertOptions) => Promise<void>;
};

const DialogContext = createContext<DialogContextValue | null>(null);

export function DialogProvider({ children }: { children: React.ReactNode }) {
  const [dialog, setDialog] = useState<DialogState | null>(null);

  const confirmResolverRef = useRef<((value: boolean) => void) | null>(null);
  const alertResolverRef = useRef<(() => void) | null>(null);

  const value = useMemo<DialogContextValue>(() => {
    return {
      confirm: (options) => {
        return new Promise<boolean>((resolve) => {
          confirmResolverRef.current = resolve;
          setDialog({
            kind: 'confirm',
            options: {
              title: options.title,
              message: options.message,
              confirmText: options.confirmText || '确认',
              cancelText: options.cancelText || '取消',
              danger: !!options.danger,
            },
          });
        });
      },
      alert: (options) => {
        return new Promise<void>((resolve) => {
          alertResolverRef.current = resolve;
          setDialog({
            kind: 'alert',
            options: {
              title: options.title,
              message: options.message,
              okText: options.okText || '知道了',
            },
          });
        });
      },
    };
  }, []);

  const close = () => setDialog(null);

  const onConfirm = () => {
    const resolve = confirmResolverRef.current;
    confirmResolverRef.current = null;
    close();
    resolve?.(true);
  };

  const onCancel = () => {
    const resolve = confirmResolverRef.current;
    confirmResolverRef.current = null;
    close();
    resolve?.(false);
  };

  const onAlertOk = () => {
    const resolve = alertResolverRef.current;
    alertResolverRef.current = null;
    close();
    resolve?.();
  };

  return (
    <DialogContext.Provider value={value}>
      {children}
      {dialog && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-[100] p-4">
          <div className="bg-white rounded-lg w-full max-w-lg p-6">
            <div className="mb-2">
              <h3 className="text-lg font-bold text-gray-900">{dialog.options.title}</h3>
            </div>
            {'message' in dialog.options && dialog.options.message && (
              <div className="text-sm text-gray-700 whitespace-pre-wrap">{dialog.options.message}</div>
            )}
            <div className="flex justify-end gap-2 mt-6">
              {dialog.kind === 'confirm' ? (
                <>
                  <Button variant="outline" onClick={onCancel}>
                    {dialog.options.cancelText}
                  </Button>
                  <Button
                    onClick={onConfirm}
                    className={dialog.options.danger ? 'bg-red-600 hover:bg-red-700' : undefined}
                  >
                    {dialog.options.confirmText}
                  </Button>
                </>
              ) : (
                <Button onClick={onAlertOk}>{dialog.options.okText}</Button>
              )}
            </div>
          </div>
        </div>
      )}
    </DialogContext.Provider>
  );
}

export function useDialog() {
  const ctx = useContext(DialogContext);
  if (!ctx) {
    throw new Error('useDialog must be used within DialogProvider');
  }
  return ctx;
}
