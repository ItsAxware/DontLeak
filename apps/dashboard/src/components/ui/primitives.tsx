import * as DialogPrimitive from "@radix-ui/react-dialog";
import * as SwitchPrimitive from "@radix-ui/react-switch";
import * as TabsPrimitive from "@radix-ui/react-tabs";
import { cva, type VariantProps } from "class-variance-authority";
import * as React from "react";
import { cn } from "../../lib/utils.js";

const buttonVariants = cva(
  "inline-flex min-h-11 items-center justify-center gap-2 rounded-[6px] px-4 py-2 text-sm font-medium transition-colors duration-100 select-none disabled:opacity-50",
  {
    variants: {
      variant: {
        primary:
          "bg-[var(--accent-amber)] text-[var(--bg-canvas)] font-semibold border border-transparent hover:bg-[var(--accent-amber-hover)] active:bg-[var(--accent-amber-active)] active:translate-y-[1px]",
        secondary:
          "bg-[var(--bg-surface)] text-[var(--ink-primary)] border border-[var(--border-control)] hover:bg-[var(--bg-elevated)] hover:border-[var(--ink-primary)] active:translate-y-[1px]",
        danger:
          "bg-[var(--bg-elevated)] text-[var(--status-danger)] border border-[var(--status-danger)] hover:bg-[#331c1a] active:translate-y-[1px]",
        ghost:
          "bg-transparent text-[var(--ink-primary)] border border-transparent hover:border-[var(--border-control)] hover:bg-[var(--bg-elevated)] active:translate-y-[1px]",
      },
      size: {
        default: "min-h-11 px-4",
        sm: "min-h-11 px-3 text-xs",
      },
    },
    defaultVariants: {
      variant: "secondary",
      size: "default",
    },
  },
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, type = "button", ...props }, ref) => (
    <button ref={ref} type={type} className={cn(buttonVariants({ variant, size }), className)} {...props} />
  ),
);
Button.displayName = "Button";

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  ({ className, ...props }, ref) => (
    <input
      ref={ref}
      className={cn(
        "min-h-11 w-full rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3 py-2 text-sm text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)] hover:border-[var(--ink-primary)] disabled:opacity-50",
        className,
      )}
      {...props}
    />
  ),
);
Input.displayName = "Input";

export const Textarea = React.forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement>>(
  ({ className, ...props }, ref) => (
    <textarea
      ref={ref}
      className={cn(
        "min-h-36 w-full rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-canvas)] p-3 text-sm text-[var(--ink-primary)] placeholder:text-[var(--ink-muted)] hover:border-[var(--ink-primary)] disabled:opacity-50",
        className,
      )}
      {...props}
    />
  ),
);
Textarea.displayName = "Textarea";

export const Select = React.forwardRef<HTMLSelectElement, React.SelectHTMLAttributes<HTMLSelectElement>>(
  ({ className, ...props }, ref) => (
    <select
      ref={ref}
      className={cn(
        "min-h-11 w-full rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-canvas)] px-3 py-2 text-sm text-[var(--ink-primary)] hover:border-[var(--ink-primary)] disabled:opacity-50",
        className,
      )}
      {...props}
    />
  ),
);
Select.displayName = "Select";

export function Label({ className, ...props }: React.LabelHTMLAttributes<HTMLLabelElement>) {
  return <label className={cn("block text-sm font-medium text-[var(--ink-primary)] mb-1.5", className)} {...props} />;
}

export const Switch = React.forwardRef<
  React.ComponentRef<typeof SwitchPrimitive.Root>,
  React.ComponentPropsWithoutRef<typeof SwitchPrimitive.Root>
>(({ className, ...props }, ref) => (
  <SwitchPrimitive.Root
    ref={ref}
    className={cn(
      "group inline-flex min-h-11 min-w-11 shrink-0 items-center justify-center rounded-[6px] disabled:opacity-50",
      className,
    )}
    {...props}
  >
    <span
      aria-hidden="true"
      className="inline-flex h-6 w-11 items-center rounded-[4px] border border-[var(--border-control)] bg-[var(--bg-canvas)] transition-colors group-data-[state=checked]:border-[var(--accent-amber)] group-data-[state=checked]:bg-[var(--accent-amber)]"
    >
      <SwitchPrimitive.Thumb className="pointer-events-none block h-4 w-4 rounded-[2px] bg-[var(--ink-primary)] transition-transform translate-x-1 data-[state=checked]:translate-x-5 data-[state=checked]:bg-[var(--bg-canvas)]" />
    </span>
  </SwitchPrimitive.Root>
));
Switch.displayName = "Switch";

export function StatusTag({
  tone,
  children,
}: {
  tone: "clean" | "sanitized" | "blocked" | "error" | "neutral";
  children: React.ReactNode;
}) {
  const styles: Record<typeof tone, string> = {
    clean: "border-[var(--status-ok)] text-[var(--status-ok)] bg-[#142419]",
    sanitized: "border-[var(--accent-amber)] text-[var(--accent-amber)] bg-[#281f12]",
    blocked: "border-[var(--status-danger)] text-[var(--status-danger)] bg-[#2b1715]",
    error: "border-[var(--status-danger)] text-[var(--status-danger)] bg-[#2b1715]",
    neutral: "border-[var(--border-control)] text-[var(--ink-muted)] bg-[var(--bg-canvas)]",
  };
  const marker: Record<typeof tone, string> = {
    clean: "●",
    sanitized: "◆",
    blocked: "■",
    error: "▲",
    neutral: "",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-[4px] border px-2 py-0.5 font-mono-tech text-xs font-medium whitespace-nowrap",
        styles[tone],
      )}
    >
      {marker[tone] && <span aria-hidden="true" className="text-[10px] leading-none">{marker[tone]}</span>}
      {children}
    </span>
  );
}

export const Dialog = DialogPrimitive.Root;
export const DialogTrigger = DialogPrimitive.Trigger;
export const DialogClose = DialogPrimitive.Close;

export function DialogContent({
  children,
  className,
  ...props
}: React.ComponentPropsWithoutRef<typeof DialogPrimitive.Content>) {
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay className="fixed inset-0 z-40 bg-black/75" />
      <DialogPrimitive.Content
        className={cn(
          // Elevated modal surface is the single place shadow is used, marking true modal elevation (R-12).
          "fixed left-1/2 top-1/2 z-50 w-[calc(100vw-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 rounded-[8px] border border-[var(--border-control)] bg-[var(--bg-elevated)] p-6 text-[var(--ink-primary)] shadow-2xl",
          className,
        )}
        {...props}
      >
        {children}
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  );
}

export const DialogTitle = DialogPrimitive.Title;
export const DialogDescription = DialogPrimitive.Description;

export const Tabs = TabsPrimitive.Root;

export function TabsList({ className, ...props }: React.ComponentPropsWithoutRef<typeof TabsPrimitive.List>) {
  return (
    <TabsPrimitive.List
      className={cn(
        "inline-flex flex-wrap gap-2 border-b border-[var(--border-subtle)] pb-2",
        className,
      )}
      {...props}
    />
  );
}

export function TabsTrigger({ className, ...props }: React.ComponentPropsWithoutRef<typeof TabsPrimitive.Trigger>) {
  return (
    <TabsPrimitive.Trigger
      className={cn(
        "min-h-11 rounded-[6px] border border-[var(--border-control)] bg-[var(--bg-surface)] px-3.5 py-2 text-sm text-[var(--ink-muted)] hover:text-[var(--ink-primary)] data-[state=active]:border-[var(--accent-amber)] data-[state=active]:bg-[var(--bg-elevated)] data-[state=active]:font-semibold data-[state=active]:text-[var(--ink-primary)]",
        className,
      )}
      {...props}
    />
  );
}

export const TabsContent = TabsPrimitive.Content;
