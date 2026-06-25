class TrainingDataFilter:

    BLOCKING_FLAGS = [
        # ── Classic attack signatures ──────────────────────────
        'union_select_flag',           # UNION SELECT → SQLi مؤكد
        'or_true_flag',                # OR 1=1 → SQLi bypass
        'comment_sequence_flag',       # -- أو # أو /* → SQLi comment
        'script_tag_flag',             # <script> → XSS مؤكد
        'suspicious_user_agent_flag',  # sqlmap, nikto, burp, hydra...

        # ── New attack type signatures (migration 0002) ────────
        'ssrf_flag',                   # SSRF → internal network probe
        'xxe_flag',                    # XXE → XML external entity
        'ssti_flag',                   # SSTI → template injection
        'malicious_upload_flag',       # webshell / disguised upload
        'negative_amount_flag',        # business logic abuse
        'business_logic_flag',         # is_admin=1, role=admin, price=0
        'csrf_suspicious_flag',        # sensitive POST without referer
        'open_redirect_flag',          # external redirect injection
        'clickjacking_flag',           # clickjacking indicator
    ]


    COUNT_THRESHOLDS = {
        'sql_keyword_count'      : 3,
        'xss_keyword_count'      : 1,
        'traversal_keyword_count': 1,
        'command_keyword_count'  : 1,
        'suspicious_token_count' : 15,
        'json_depth'             : 8,
    }


    RATIO_THRESHOLDS = {
        'entropy_score'     : 5.5,
        'special_char_ratio': 0.35,
        'encoded_char_ratio': 0.25,
    }

    def filter_clean_samples(self, queryset):

        clean   = []
        removed = 0
        removal_reasons = {}

        for sf in queryset:
            is_bad, reason = self._is_suspicious(sf)

            if is_bad:
                removed += 1
                removal_reasons[reason] = removal_reasons.get(reason, 0) + 1
            else:
                clean.append(sf)

        total = len(clean) + removed
        self._print_report(total, clean, removed, removal_reasons)

        return clean

    def _is_suspicious(self, sf):

        for flag_name in self.BLOCKING_FLAGS:
            if getattr(sf, flag_name, False):
                return True, f"flag:{flag_name}"

        for field, max_val in self.COUNT_THRESHOLDS.items():
            value = getattr(sf, field, 0)
            if value > max_val:
                return True, f"count:{field}={value}"

        for field, max_val in self.RATIO_THRESHOLDS.items():
            value = getattr(sf, field, 0.0)
            if value > max_val:
                return True, f"ratio:{field}={value:.3f}"

        return False, None

    def get_contamination_report(self, queryset):

        total      = 0
        suspicious = 0
        breakdown  = {}

        for sf in queryset:
            total += 1
            is_bad, reason = self._is_suspicious(sf)
            if is_bad:
                suspicious += 1
                category = reason.split(':')[0]
                breakdown[category] = breakdown.get(category, 0) + 1

        contamination_rate = (suspicious / total * 100) if total > 0 else 0

        return {
            'total_samples'     : total,
            'suspicious_samples': suspicious,
            'clean_samples'     : total - suspicious,
            'contamination_rate': round(contamination_rate, 2),
            'breakdown'         : breakdown,
            'is_safe_to_train'  : contamination_rate < 20,
        }

    def _print_report(self, total, clean, removed, reasons):

        print("\n" + "="*50)
        print("[TrainingFilter] Contamination Report")
        print("="*50)
        print(f"  Total samples   : {total}")
        print(f"  Clean samples   : {len(clean)}")
        print(f"  Removed samples : {removed}")

        if total > 0:
            rate = removed / total * 100
            print(f"  Contamination   : {rate:.1f}%")

            if rate > 20:
                print("  ⚠️  WARNING: High contamination rate!")
                print("     Consider collecting more clean baseline data.")
            else:
                print("  ✅ Contamination rate is acceptable.")

        if reasons:
            print("\n  Removal breakdown:")
            for reason, count in sorted(
                reasons.items(), key=lambda x: -x[1]
            ):
                print(f"    {reason:<45} → {count} samples")

        print("="*50 + "\n")