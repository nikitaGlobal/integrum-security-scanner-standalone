<?php
/**
 * Tracks which scan job the admin page is currently attached to.
 *
 * @package Integrum\SecurityScanner\Models
 */

declare( strict_types = 1 );

namespace Integrum\SecurityScanner\Models;

/**
 * Wraps the active-job transient and its rate-limit marker.
 *
 * The pointer has to outlive the 1-hour per-job state TTL while the page
 * keeps polling, but rewriting it on every 4-second poll would hammer the
 * options table, so refreshes are gated by a short-lived marker transient.
 */
final class ActiveJob {

	/**
	 * Transient holding the current job id.
	 */
	private const KEY = 'integrum_security_scanner_active_job';

	/**
	 * Marker transient that gates TTL refreshes.
	 */
	private const TOUCH_KEY = 'integrum_security_scanner_active_job_touch';

	/**
	 * How often the pointer may be re-armed.
	 */
	private const TOUCH_INTERVAL = 30 * MINUTE_IN_SECONDS;

	/**
	 * Pointer lifetime.
	 */
	private const TTL = HOUR_IN_SECONDS;

	/**
	 * Stores the job id and drops any stale refresh marker.
	 *
	 * @param string $job_id Scan job id.
	 *
	 * @throws \InvalidArgumentException When the id is rejected by sanitize().
	 */
	public function start( string $job_id ): void {
		if ( '' === self::sanitize( $job_id ) ) {
			throw new \InvalidArgumentException( 'Unsupported scan job id format.' );
		}

		set_transient( self::KEY, $job_id, self::TTL );
		delete_transient( self::TOUCH_KEY );
	}

	/**
	 * Validates a job id before it becomes part of a transient option name.
	 *
	 * option_name is limited to 191 characters, so an unexpected format is
	 * rejected instead of truncated. The rule is the same for ids coming from
	 * the browser and ids returned by the scanner, so a stored pointer can
	 * always be echoed back by the page and accepted again.
	 *
	 * Any printable, non-space ASCII character is accepted: the id is used as
	 * a transient-name fragment (not a path), escaped in HTML and
	 * URL-encoded in requests, so the only real constraints are length and
	 * the absence of whitespace/control characters. A narrow allow-list
	 * rejected valid ids with base64 or GUID-brace characters and left the
	 * server-side job orphaned.
	 *
	 * @param string $job_id Raw job id.
	 * @return string Valid id, or an empty string when rejected.
	 */
	public static function sanitize( string $job_id ): string {
		return 1 === preg_match( '/^[\x21-\x7E]{1,96}$/', $job_id ) ? $job_id : '';
	}

	/**
	 * Returns the active job id, or an empty string when there is none.
	 */
	public function get(): string {
		$job_id = get_transient( self::KEY );
		return is_string( $job_id ) ? $job_id : '';
	}

	/**
	 * Re-arms the pointer TTL, rate-limited to once per TOUCH_INTERVAL.
	 *
	 * A pointer naming another job is left alone: a stale tab still polling a
	 * previous job must not pull the pointer back onto it after a newer scan
	 * has replaced it. A missing pointer (evicted or expired) is re-created
	 * for the job that is demonstrably still being polled, so a reload can
	 * resume it.
	 *
	 * @param string $job_id Scan job id.
	 */
	public function touch( string $job_id ): void {
		$current = $this->get();
		if ( '' !== $current && $current !== $job_id ) {
			return;
		}

		if ( false !== get_transient( self::TOUCH_KEY ) ) {
			return;
		}
		set_transient( self::TOUCH_KEY, 1, self::TOUCH_INTERVAL );
		set_transient( self::KEY, $job_id, self::TTL );
	}

	/**
	 * Forgets the active job and its marker.
	 */
	public function clear(): void {
		delete_transient( self::KEY );
		delete_transient( self::TOUCH_KEY );
	}
}
