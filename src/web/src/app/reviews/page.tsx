"use client";

import React from "react";

import { AuthGuard } from "@/components/AuthGuard";
import { ReviewQueueView } from "@/features/reviews/ReviewQueueView";

export default function ReviewsPage() {
  return (
    <AuthGuard requiredPermissions={["reviews:read"]}>
      <ReviewQueueView />
    </AuthGuard>
  );
}
