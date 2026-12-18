"""Real SQLite schema tests, independent of the legacy controller database."""
import pathlib
import sqlite3
import unittest


class RelationalSchemaTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("PRAGMA foreign_keys=ON")
        schema = pathlib.Path(__file__).resolve().parents[1] / "internal/relational/schema.sql"
        self.db.executescript(schema.read_text().replace("BYTEA", "BLOB"))
        self.db.execute("INSERT INTO networks(id,name,description,prefix,prefix6) VALUES ('n','Home','','10.1.0.0/24','fd00::/64')")
        self.db.execute("INSERT INTO execution_hosts VALUES ('h','Host','hash',false)")
        self.db.execute("INSERT INTO users VALUES ('u','user','','','hash','local',false,1)")
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_foreign_keys_and_cascade(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO execution_workloads VALUES ('missing','w','g','custom','running',1)")
        self.db.execute("INSERT INTO execution_workloads VALUES ('h','w','g','custom','running',1)")
        self.db.execute("DELETE FROM execution_hosts WHERE id='h'")
        self.assertEqual(self.db.execute("SELECT count(*) FROM execution_workloads").fetchone()[0], 0)

    def test_recovery_and_audit_rollback(self):
        self.db.execute("INSERT INTO recovery_codes VALUES ('u','hash')")
        self.db.commit()
        with self.assertRaises(RuntimeError):
            with self.db:
                self.db.execute("DELETE FROM recovery_codes WHERE user_id='u' AND code_hash='hash'")
                self.db.execute("UPDATE audit_cursor SET last_id=last_id+1 WHERE id=1")
                self.db.execute("INSERT INTO audit_events SELECT last_id,'identity',1,'2026-01-01','u','consume','u' FROM audit_cursor WHERE id=1")
                raise RuntimeError("simulated interruption")
        self.assertEqual(self.db.execute("SELECT count(*) FROM recovery_codes").fetchone()[0], 1)
        self.assertEqual(self.db.execute("SELECT count(*) FROM audit_events").fetchone()[0], 0)
        self.assertEqual(self.db.execute("SELECT last_id FROM audit_cursor").fetchone()[0], 0)

    def test_global_audit_cursor_and_fence(self):
        self.db.execute("INSERT INTO controller_installation(id,instance,owner) VALUES (1,'installation','first')")
        self.db.execute("UPDATE controller_installation SET owner='second' WHERE instance='installation'")
        self.assertEqual(self.db.execute("UPDATE controller_installation SET owner=owner WHERE owner='first'").rowcount, 0)
        self.assertEqual(self.db.execute("UPDATE controller_installation SET owner=owner WHERE owner='second'").rowcount, 1)
        for source in ('network', 'identity'):
            with self.db:
                self.db.execute("UPDATE audit_cursor SET last_id=last_id+1 WHERE id=1")
                self.db.execute("INSERT INTO audit_events SELECT last_id,?,1,'2026-01-01','u','test','u' FROM audit_cursor WHERE id=1", (source,))
        self.assertEqual(self.db.execute("SELECT id,source FROM audit_events WHERE id>0 ORDER BY id LIMIT 1").fetchall(), [(1, 'network')])
        self.assertEqual(self.db.execute("SELECT id,source FROM audit_events WHERE id>1 ORDER BY id LIMIT 1").fetchall(), [(2, 'identity')])

    def test_workload_revision_and_constraints(self):
        self.db.execute("INSERT INTO execution_workloads VALUES ('h','w','g','custom','running',1)")
        q = "UPDATE execution_workloads SET desired_state=?, revision=revision+1 WHERE host_id=? AND name=? AND deployment_id=? AND revision=?"
        self.assertEqual(self.db.execute(q, ('stopped','h','w','g',1)).rowcount, 1)
        self.assertEqual(self.db.execute(q, ('running','h','w','g',1)).rowcount, 0)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE execution_workloads SET desired_state='invalid'")

    def test_unassigned_workload_and_revoked_hosts(self):
        self.db.execute("INSERT INTO execution_workloads VALUES ('h','w','g','','',0)")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE execution_workloads SET desired_state='running'")
        self.db.execute("UPDATE execution_workloads SET desired_state='running',revision=1")
        self.db.execute("UPDATE execution_hosts SET revoked=true,token_hash='' WHERE id='h'")
        self.db.execute("INSERT INTO execution_hosts VALUES ('h2','Other','',true)")
        self.db.execute("INSERT INTO execution_hosts VALUES ('h3','Active','unique',false)")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO execution_hosts VALUES ('h4','Active','unique',false)")

    def test_retired_device_survives_network_removal(self):
        self.db.execute("INSERT INTO devices VALUES ('d','n','Device','key','','10.1.0.2','fd00::2','','u','2026-01-01',true,false)")
        with self.db:
            self.db.execute("DELETE FROM devices WHERE id='d'")
            self.db.execute("DELETE FROM networks WHERE id='n'")
            self.db.execute("INSERT INTO retired_networks VALUES ('n')")
            self.db.execute("INSERT INTO retired_devices VALUES ('d','n','Device','key','','10.1.0.2','u','2026-01-01',false)")
        self.assertEqual(self.db.execute("SELECT public_key FROM retired_devices").fetchone()[0], 'key')
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_startup_invariants(self):
        query = (pathlib.Path(__file__).resolve().parents[1] / "internal/relational/invariants.sql").read_text()
        self.assertEqual(self.db.execute(query).fetchall(), [])
        self.db.execute("INSERT INTO recovery_codes VALUES ('u','hash')")
        self.assertIn(('recovery code without MFA',), self.db.execute(query).fetchall())
        self.db.execute("INSERT INTO mfa_credentials VALUES ('u','secret',0)")
        self.db.execute("UPDATE audit_cursor SET last_id=1 WHERE id=1")
        self.assertIn(('audit cursor or global sequence',), self.db.execute(query).fetchall())
        self.db.execute("INSERT INTO audit_events VALUES (1,'network',2,'2026-01-01','u','test','u')")
        self.assertIn(('domain audit sequence',), self.db.execute(query).fetchall())
        self.db.execute("UPDATE audit_events SET sequence=1")
        self.db.execute("INSERT INTO retired_networks VALUES ('n')")
        self.assertIn(('active and retired network overlap',), self.db.execute(query).fetchall())
        self.db.execute("DELETE FROM retired_networks")
        self.assertEqual(self.db.execute(query).fetchall(), [])


if __name__ == '__main__':
    unittest.main()
