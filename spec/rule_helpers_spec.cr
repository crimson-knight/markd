require "./spec_helper"

describe Markd::Rule do
  describe ".table_heading_separator?" do
    it "accepts separator rows with alignment colons, outer pipes and trailing space" do
      Markd::Rule.table_heading_separator?("| :-- | --: | :-: |").should be_true
      Markd::Rule.table_heading_separator?("---|---").should be_true
      Markd::Rule.table_heading_separator?("-  ").should be_true
      Markd::Rule.table_heading_separator?("-\u0085").should be_true
      Markd::Rule.table_heading_separator?("᠎-᠎").should be_true
      Markd::Rule.table_heading_separator?("--|\n").should be_true
    end

    it "rejects rows that are not separators" do
      Markd::Rule.table_heading_separator?("").should be_false
      Markd::Rule.table_heading_separator?("| a | b |").should be_false
      Markd::Rule.table_heading_separator?("--|\n\n").should be_false
      Markd::Rule.table_heading_separator?("-:" * 20 + "x").should be_false
    end
  end

  describe ".has_an_unescaped_pipe?" do
    it "finds a pipe without a backslash right before it" do
      Markd::Rule.has_an_unescaped_pipe?("a | b").should be_true
      Markd::Rule.has_an_unescaped_pipe?("a \\| b").should be_false
      Markd::Rule.has_an_unescaped_pipe?("a \\\\| b").should be_false
    end
  end

  describe ".split_on_unescaped_pipes" do
    it "splits on unescaped pipes, keeping empty cells and escaped pipes" do
      Markd::Rule.split_on_unescaped_pipes("|a||b\\|c|").should eq(["", "a", "", "b\\|c", ""])
      Markd::Rule.split_on_unescaped_pipes("é|ü").should eq(["é", "ü"])
      Markd::Rule.split_on_unescaped_pipes("").should eq([""])
    end
  end

  it "renders a long failed separator row without exceeding the regex match limit" do
    html = Markd.to_html("a | b\n" + "-:" * 20 + "x\n", Markd::Options.new(gfm: true))
    html.should contain("a | b")
  end
end
