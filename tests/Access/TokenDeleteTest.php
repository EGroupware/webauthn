<?php
/**
 * EGroupware WebAuthn: deleting tokens from the Preferences security tab
 *
 * @link https://www.egroupware.org
 * @package webauthn
 * @license http://opensource.org/licenses/gpl-license.php GPL - GNU General Public License
 */

namespace EGroupware\WebAuthn\Access;

require_once __DIR__.'/../../../api/tests/LoggedInTest.php';
require_once __DIR__.'/../../../api/tests/AclFixtureTrait.php';

use EGroupware\Api;
use EGroupware\Api\AclFixtureTrait;
use EGroupware\Api\LoggedInTest;
use EGroupware\WebAuthn\Register;

/**
 * Register::action() deletes the selected tokens (by pubkey_id) of the current user only.
 *
 * Owner and actor are fresh accounts in a test group only, each with one dummy token row (not a usable
 * credential). The rows are removed in tearDown(), the accounts are deleted afterwards.
 */
class TokenDeleteTest extends LoggedInTest
{
	use AclFixtureTrait;

	const TABLE = 'egw_webauthn_pubkeys';

	/** @var int[] token rows to remove */
	protected $ids = [];

	protected function tearDown() : void
	{
		try
		{
			if ($this->ids)
			{
				$GLOBALS['egw']->db->delete(self::TABLE, ['pubkey_id' => $this->ids], __LINE__, __FILE__, 'webauthn');
			}
			$this->ids = [];
		}
		finally
		{
			$this->restoreAclFixtures();
			parent::tearDown();
		}
	}

	/**
	 * Insert a dummy token row of an account
	 */
	protected function token(int $account_id) : int
	{
		$db = $GLOBALS['egw']->db;
		$db->insert(self::TABLE, [
			'pubkey_credential_id' => 'acltest_'.bin2hex(random_bytes(6)),
			'pubkey_json' => '{}',
			'pubkey_created' => new Api\DateTime('now'),
			'account_id' => $account_id,
		], false, __LINE__, __FILE__, 'webauthn');
		return $this->ids[] = (int)$db->get_last_insert_id(self::TABLE, 'pubkey_id');
	}

	/**
	 * pubkey_deleted of a token row: null if not deleted, false if the row is gone
	 */
	protected function deleted(int $id)
	{
		$row = $GLOBALS['egw']->db->select(self::TABLE, 'pubkey_deleted', ['pubkey_id' => $id],
			__LINE__, __FILE__, false, '', 'webauthn')->fetch();
		return $row ? $row['pubkey_deleted'] : false;
	}

	/**
	 * The delete action as submitted from the token list
	 */
	protected static function deleteAction(int $id) : void
	{
		Register::action(['tabs' => 'webauthn.tokens', 'webauthn' => ['selected' => [$id], 'action' => 'delete']]);
	}

	/**
	 * @return int[] [owner, actor]
	 */
	protected function accounts() : array
	{
		$owner = $this->createTestAccount();
		$actor = $this->createTestAccount();
		$group = $this->createTestGroup([$owner, $actor]);
		$this->isolateTestAccount($owner, [$group], []);
		$this->isolateTestAccount($actor, [$group], []);
		return [$owner, $actor];
	}

	public function testDeleteOfAnotherUsersTokenIsRefused()
	{
		[$owner, $actor] = $this->accounts();
		$foreign = $this->token($owner);

		$this->asTestAccount($actor, fn() => self::deleteAction($foreign));

		$this->assertNull($this->deleted($foreign), "another user's token must stay untouched");
	}

	public function testDeleteOfOwnTokenWorks()
	{
		[, $actor] = $this->accounts();
		$own = $this->token($actor);

		$this->asTestAccount($actor, fn() => self::deleteAction($own));

		$this->assertNotNull($this->deleted($own), 'the own token must be marked deleted');
		$this->assertNotFalse($this->deleted($own), 'a first delete marks the token, it does not remove the row');
	}
}
