import React from "react";

type BadgeProps = React.HTMLAttributes<HTMLSpanElement> & {
  variant?: "default" | "destructive";
  className?: string;
  children: React.ReactNode;
};

export const Badge = React.forwardRef<HTMLSpanElement, BadgeProps>(
  ({ children, className = "", variant = "default", ...rest }, ref) => {
    const v =
      variant === "destructive"
        ? "bg-red-100 text-red-700 border-red-200"
        : "bg-slate-900 text-white border-slate-900";

    return (
      <span
        ref={ref}
        {...rest} // <-- тут и попадёт title, onClick и т.д.
        className={`inline-flex items-center px-2 py-1 text-xs rounded-2xl border ${v} ${className}`}
      >
        {children}
      </span>
    );
  }
);
Badge.displayName = "Badge";
