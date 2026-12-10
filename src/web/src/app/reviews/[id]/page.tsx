"use client";

import { useParams } from "next/navigation";
import React from "react";

import { AuthGuard } from "@/components/AuthGuard";
import { ReviewDetailView } from "@/features/reviews/ReviewDetailView";

export default function ReviewDetailPage() {
  const params = useParams<{ id: string }>();
  const reviewId = typeof params.id === "string" ? params.id : "";

  return (
    <AuthGuard requiredPermissions={["reviews:read"]}>
      <ReviewDetailView reviewId={reviewId} />
    </AuthGuard>
  );
}
