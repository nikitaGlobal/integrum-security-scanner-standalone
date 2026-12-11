<?php
/**
 * Logger backed by PHP/WordPress native `error_log()`.
 *
 * Error-level events (a stalled job, failed registration) are always
 * written — they are the only production trace of why a scan died; the
 * `integrum_security_scanner_logging_enabled` filter can silence them with
 * an explicit boolean false. Debug-level events (every HTTP call) follow
 * `WP_DEBUG`; the same filter can force them on for a diagnosis. When
 * `WP_DEBUG_LOG` is enabled, WordPress routes `error_log()` output to
 * `wp-content/debug.log`; otherwise it lands in the server PHP error log.
 * No custom file is created.
 *
 * @package Integrum\SecurityScanner\Models
 */

declare( strict_types = 1 );

namespace Integrum\SecurityScanner\Models;

use Integrum\SecurityScanner\Contracts\CredentialStorageInterface;
use Integrum\SecurityScanner\Contracts\LoggerInterface;

/**
 * Thin adapter over error_log() with credential redaction.
 */
final class WpLogger implements LoggerInterface {

	/**
	 * Filter that can force logging on (or off) regardless of WP_DEBUG.
	 */
	public const ENABLED_FILTER = 'integrum_security_scanner_logging_enabled';

	/**
	 * Redactor for log context.
	 */
	private CredentialRedactor $redactor;

	/**
	 * Line writer; null means the native error_log().
	 */
	private ?\Closure $writer;

	/**
	 * Constructor.
	 *
	 * @param CredentialStorageInterface|null $storage Optional credentials for value masking.
	 * @param callable|null                   $writer  Optional line writer (tests).
	 */
	public function __construct( ?CredentialStorageInterface $storage = null, ?callable $writer = null ) {
		$this->redactor = new CredentialRedactor( $storage );
		$this->writer   = null !== $writer ? \Closure::fromCallable( $writer ) : null;
	}

	/**
	 * Whether debug-level logging is enabled for the current request.
	 *
	 * Debug lines (every HTTP call, submitted hashes) follow WP_DEBUG by
	 * default; the ENABLED_FILTER hook allows turning them on for a
	 * temporary production diagnosis.
	 */
	public static function is_enabled(): bool {
		$override = apply_filters( self::ENABLED_FILTER, null );
		if ( null !== $override ) {
			return (bool) $override;
		}
		return defined( 'WP_DEBUG' ) && WP_DEBUG;
	}

	/**
	 * Whether error-level logging is enabled.
	 *
	 * Errors (a stalled job, an unresolvable action, a failed registration)
	 * are written by default even on production — without them a scan that
	 * silently stalled is indistinguishable from a server-side failure in
	 * the log. An explicit boolean false from the ENABLED_FILTER turns
	 * everything off.
	 */
	public static function errors_enabled(): bool {
		return false !== apply_filters( self::ENABLED_FILTER, null );
	}

	/**
	 * {@inheritdoc}
	 */
	public function debug( string $message, array $context = array() ): void {
		$this->log( 'DEBUG', $message, $context );
	}

	/**
	 * {@inheritdoc}
	 */
	public function error( string $message, array $context = array() ): void {
		$this->log( 'ERROR', $message, $context );
	}

	/**
	 * Formats one line and hands it to error_log().
	 *
	 * @param string               $level   Level name.
	 * @param string               $message Message.
	 * @param array<string, mixed> $context Context.
	 */
	private function log( string $level, string $message, array $context ): void {
		// Error-level events must reach the production log: they are the only
		// trace of a stalled scan. Debug-level noise stays behind WP_DEBUG.
		$allowed = 'error' === strtolower( $level ) ? self::errors_enabled() : self::is_enabled();
		if ( ! $allowed ) {
			return;
		}

		$context = $this->redactor->redact_context( $context );
		// One record per line: a remote-provided message must not forge entries.
		$line    = '[' . gmdate( 'Y-m-d H:i:s' ) . '] ' . $level . ' ' . preg_replace( '/[\r\n]+/', ' ', $message );
		if ( array() !== $context ) {
			$encoded = wp_json_encode( $context );
			if ( false !== $encoded ) {
				$line .= ' ' . $encoded;
			}
		}

		if ( null !== $this->writer ) {
			( $this->writer )( $line );
			return;
		}

		error_log( $line ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
	}
}
