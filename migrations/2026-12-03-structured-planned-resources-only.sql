ALTER TABLE planning_execution
  DROP COLUMN IF EXISTS planned_work,
  DROP COLUMN IF EXISTS planned_manpower,
  DROP COLUMN IF EXISTS planned_equipment,
  DROP COLUMN IF EXISTS planned_materials;
