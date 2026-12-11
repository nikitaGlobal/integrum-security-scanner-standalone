/**
 * Scan results, rendered into the directory selector tree (unified tree):
 * every scanned file becomes a row under its folder, and every folder with
 * scanned files gets a badge summarising its subtree — ⚠ N for findings,
 * ✓ N for clean. Folders with findings are expanded automatically so the
 * problems are visible without extra clicks.
 */
import { fetchJSON } from './ajax.js';
import { renderFile, dirname } from './fileTree.js';
import { materializeFolder } from './dirTree.js';

const treeEl = document.querySelector( '.iss-dirtree' );
const filterWrap = document.getElementById( 'iss-only-suspicious-wrap' );
const onlySuspicious = document.getElementById( 'iss-only-suspicious' );

const RESULTS_ATTEMPTS = 3;
const RESULTS_RETRY_DELAY_MS = 1500;

/**
 * Fetches the verdicts for a finished job and attaches them to the tree.
 * Resolves with `{ rows, failed }`: `failed` means the rows could not be
 * fetched at all, which is distinct from the scanner legitimately returning
 * an empty list once a job completes.
 *
 * Every failure is retried, including server-side refusals surfaced as
 * `{success:false}` (the PHP layer converts 5xx load-shedding and 429 rate
 * limits into a JSON error, and the API documents those responses as
 * retryable). Reading results is idempotent, so extra attempts are safe.
 * The retry happens client-side only: the job pointer is cleared the moment
 * completion is observed, so a page reload cannot re-issue this request.
 *
 * @param {string} jobId          Job id.
 * @param {number} [attempt]      Current attempt, 1-based.
 * @return {Promise<{rows: Array<{file_path: string, status: string}>, failed: boolean}>}
 */
export function loadResults( jobId, attempt ) {
	const tries = attempt || 1;
	return fetchJSON( 'integrum_security_scanner_results', { job_id: jobId } )
		.then( function ( payload ) {
			if ( ! payload || ! payload.success ) {
				throw new Error( 'results unavailable' );
			}
			const rows = ( payload.data && payload.data.results ) || [];
			attachResults( rows );
			return { rows: rows, failed: false };
		} )
		.catch( function () {
			if ( tries >= RESULTS_ATTEMPTS ) {
				return { rows: [], failed: true };
			}
			return new Promise( function ( resolve ) {
				window.setTimeout( resolve, RESULTS_RETRY_DELAY_MS * tries );
			} ).then( function () {
				return loadResults( jobId, tries + 1 );
			} );
		} );
}

/**
 * Removes every result mark from the tree (file rows, badges, highlighting)
 * and hides the filter. Called before results attach and whenever the scan
 * scope is edited (the marks would no longer describe it).
 */
export function clearResults() {
	if ( ! treeEl ) {
		return;
	}
	treeEl.classList.remove( 'is-complete' );
	Array.prototype.forEach.call( treeEl.querySelectorAll( '.iss-tree__file' ), function ( el ) {
		el.remove();
	} );
	Array.prototype.forEach.call( treeEl.querySelectorAll( '.iss-node-badge' ), function ( el ) {
		el.remove();
	} );
	Array.prototype.forEach.call( treeEl.querySelectorAll( '.iss-tree__folder-name.has-problems' ), function ( el ) {
		el.classList.remove( 'has-problems' );
	} );
	if ( filterWrap ) {
		filterWrap.hidden = true;
	}
	window.__llarLastResults = [];
}

/**
 * Attaches result rows to the tree and marks the scanned folders.
 *
 * @param {Array<{file_path: string, status: string}>} rows Result rows.
 */
export function attachResults( rows ) {
	if ( ! treeEl ) {
		return;
	}

	clearResults();
	window.__llarLastResults = rows;

	// Per-folder subtree counters: rel => { scanned, alert, infected }.
	const stats = {};

	rows.forEach( function ( row ) {
		const dir = dirname( row.file_path );
		const bad = 'clean' !== row.status;
		const infected = 'infected' === row.status;

		const folder = materializeFolder( dir );
		if ( folder ) {
			const kids = folder.lastElementChild;
			if ( kids && 'UL' === kids.tagName ) {
				kids.appendChild( renderFile( row ) );
			}
		}

		// Charge the file against its folder and every ancestor.
		const segs = dir ? dir.split( '/' ) : [];
		for ( let i = 0; i <= segs.length; i++ ) {
			const rel = segs.slice( 0, i ).join( '/' );
			stats[ rel ] = stats[ rel ] || { scanned: 0, alert: 0, infected: 0 };
			++stats[ rel ].scanned;
			if ( bad ) {
				++stats[ rel ].alert;
			}
			if ( infected ) {
				++stats[ rel ].infected;
			}
		}
	} );

	Object.keys( stats ).forEach( function ( rel ) {
		const folder = materializeFolder( rel );
		if ( ! folder ) {
			return;
		}
		addBadge( folder, stats[ rel ] );
		if ( stats[ rel ].alert > 0 ) {
			markProblems( folder );
			expandChain( folder );
		}
	} );

	treeEl.classList.add( 'is-complete' );
	if ( filterWrap && rows.length ) {
		filterWrap.hidden = false;
	}
	applyFilter();
}

/**
 * Adds the summary badge to a folder row (before its child list, so the list
 * stays the last element the tree wiring relies on).
 *
 * @param {Element}                            folder Folder <li>.
 * @param {{scanned: number, alert: number, infected: number}} s Subtree counters.
 */
function addBadge( folder, s ) {
	const kids = folder.lastElementChild;
	if ( ! kids || 'UL' !== kids.tagName ) {
		return;
	}

	const badge = document.createElement( 'span' );
	if ( s.alert > 0 ) {
		badge.className = 'iss-node-badge iss-node-badge--alert' +
			( s.infected > 0 ? ' iss-node-badge--infected' : '' );
		badge.textContent = '⚠ ' + s.alert;
		badge.title = s.alert + ' suspicious/infected file(s) in this subtree';
	} else {
		badge.className = 'iss-node-badge iss-node-badge--ok';
		badge.textContent = '✓ ' + s.scanned;
		badge.title = s.scanned + ' file(s) scanned, all clean';
	}
	folder.insertBefore( badge, kids );
}

/**
 * Highlights a folder row containing findings.
 *
 * @param {Element} folder Folder <li>.
 */
function markProblems( folder ) {
	const name = folder.querySelector( ':scope > .iss-dirtree__label .iss-tree__folder-name' );
	if ( name ) {
		name.classList.add( 'has-problems' );
	}
}

/**
 * Expands the folder itself and all its ancestors (used for folders with
 * findings, so problems are immediately visible).
 *
 * @param {Element} folder Folder <li>.
 */
function expandChain( folder ) {
	// Reveal the folder's own rows first…
	const kids = folder.lastElementChild;
	if ( kids && 'UL' === kids.tagName ) {
		kids.hidden = false;
		const ownToggle = folder.querySelector( ':scope > .iss-tree__toggle' );
		if ( ownToggle ) {
			ownToggle.textContent = '▾';
		}
	}

	// …then every ancestor list so the folder itself is reachable.
	let el = folder;
	while ( el && el !== treeEl ) {
		if ( 'UL' === el.tagName && el.classList.contains( 'iss-tree__list' ) ) {
			el.hidden = false;
			const owner = el.parentElement;
			const toggle = owner && owner.querySelector( ':scope > .iss-tree__toggle' );
			if ( toggle ) {
				toggle.textContent = '▾';
			}
		}
		el = el.parentElement;
	}
}

/**
 * Applies the "suspicious only" filter to the attached result rows.
 * Pending (not yet scanned) preview rows are never hidden by it.
 *
 * When the filter is switched off, the folders holding result rows are
 * expanded: most of them are collapsed after the scan (only folders with
 * findings auto-expand), so without this the clean files would stay
 * invisible and the checkbox would look like a no-op.
 */
export function applyFilter() {
	if ( ! treeEl ) {
		return;
	}
	const hide = ! onlySuspicious || onlySuspicious.checked;
	const folders = [];
	Array.prototype.forEach.call( treeEl.querySelectorAll( '.iss-tree__file' ), function ( el ) {
		el.hidden = hide && el.classList.contains( 'is-clean' );
		if ( ! hide ) {
			const list = el.parentElement;
			if ( list && 'UL' === list.tagName && folders.indexOf( list ) === -1 ) {
				folders.push( list );
			}
		}
	} );
	folders.forEach( function ( list ) {
		if ( list.parentElement ) {
			expandChain( list.parentElement );
		}
	} );
}

export function initResultsFilter() {
	if ( onlySuspicious ) {
		onlySuspicious.addEventListener( 'change', applyFilter );
	}
}
